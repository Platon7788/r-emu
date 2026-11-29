//! PCMPESTRI / PCMPISTRM / PCMPESTRM (and PCMPISTRI for good measure),
//! validated against the host CPU's own SSE4.2 units.
//!
//! Each case builds two 16-byte operands, loads them into XMM1/XMM2 with
//! MOVDQA (XMM0 is left for the mask forms to write), sets EAX/EDX for the
//! explicit-length forms, and executes the instruction under remu64. The exact
//! same operands (and lengths) are fed to the matching native x86 or x86-64
//! intrinsic, and remu64's ECX / XMM0 / flags are asserted equal to what the
//! silicon produced. The oracle is the hardware, so no result is hand-computed
//! here — the inputs only have to *reach* each imm8 mode and output form.
//!
//! The imm8 must be a compile-time constant for the intrinsics, so the cases
//! are enumerated with literal imm8 bytes rather than looped.

#![cfg(any(target_arch = "x86", target_arch = "x86_64"))]

#[path = "common/allocation_count.rs"]
mod allocation_count;

use remu64::{Engine, EngineMode, Flags, Permission, Register, memory::MemoryTrait as _};
#[cfg(target_arch = "x86")]
use std::arch::x86::*;
#[cfg(target_arch = "x86_64")]
use std::arch::x86_64::*;

/// Optional on hosts without SSE4.2, unless this is a strict hardware run.
fn admit_oracle(available: bool, required: bool) -> bool {
    assert!(
        available || !required,
        "REMU64_REQUIRE_SSE42=1: no packed-text oracle"
    );
    available
}

fn host_has_sse42() -> bool {
    admit_oracle(
        is_x86_feature_detected!("sse4.2"),
        std::env::var("REMU64_REQUIRE_SSE42").as_deref() == Ok("1"),
    )
}

#[test]
fn optional_run_without_sse42_does_not_enter_native_code() {
    assert!(!admit_oracle(false, false));
}

#[test]
#[should_panic(expected = "no packed-text oracle")]
fn strict_run_without_sse42_refuses_the_comparison() {
    admit_oracle(false, true);
}

/// Pad a short byte sequence out to 16 bytes with `filler`.
fn padded(bytes: &[u8], filler: u8) -> [u8; 16] {
    let mut out = [filler; 16];
    out[..bytes.len()].copy_from_slice(bytes);
    out
}

/// Build a 16-byte operand of 16-bit little-endian elements, zero-filling the
/// tail (which supplies the null-word terminator the implicit forms scan for).
fn words(ws: &[u16]) -> [u8; 16] {
    let mut out = [0u8; 16];
    for (i, w) in ws.iter().enumerate() {
        out[i * 2..i * 2 + 2].copy_from_slice(&w.to_le_bytes());
    }
    out
}

/// Assemble `movdqa xmm1,[a]; movdqa xmm2,[b]; <instr>`, run it under remu64
/// with EAX=`eax`, EDX=`edx`, and return (RCX, XMM0, RFLAGS). `instr` is the
/// six raw bytes of the packed-compare instruction (opcode + ModRM 0xCA
/// selecting xmm1 as src1 and xmm2 as src2 + imm8).
fn run(instr: [u8; 6], a: [u8; 16], b: [u8; 16], eax: u32, edx: u32) -> (u64, u128, Flags) {
    const CODE_BASE: u64 = 0x1000;
    const CODE_LEN: u64 = 8 + 8 + 6;
    // Rounded up to the next 16-byte boundary rather than placed flush against
    // the code: `MOVDQA` raises `#GP(0)` on a memory operand that is not
    // 16-byte aligned. See `tests/differential/faults.rs`.
    let a_addr = (CODE_BASE + CODE_LEN).next_multiple_of(16);
    let b_addr = a_addr + 16;

    let mut code = Vec::new();
    // movdqa xmm1, [rip+disp32] at CODE_BASE, next RIP = CODE_BASE+8
    code.extend_from_slice(&[0x66, 0x0F, 0x6F, 0x0D]);
    code.extend_from_slice(&((a_addr as i64 - (CODE_BASE + 8) as i64) as i32).to_le_bytes());
    // movdqa xmm2, [rip+disp32] at CODE_BASE+8, next RIP = CODE_BASE+16
    code.extend_from_slice(&[0x66, 0x0F, 0x6F, 0x15]);
    code.extend_from_slice(&((b_addr as i64 - (CODE_BASE + 16) as i64) as i32).to_le_bytes());
    code.extend_from_slice(&instr);
    assert_eq!(code.len() as u64, CODE_LEN);

    let mut engine = Engine::new(EngineMode::Mode64);
    engine.memory.map(0x1000, 0x1000, Permission::ALL).unwrap();
    engine.memory.write(CODE_BASE, &code).unwrap();
    engine.memory.write(a_addr, &a).unwrap();
    engine.memory.write(b_addr, &b).unwrap();
    engine.reg_write(Register::RIP, CODE_BASE);
    // Distinct sentinels expose a partial ECX write or a write to the wrong
    // destination. These legacy encodings read only EAX/EDX as lengths.
    const SAVED_RCX: u64 = 0xaaaa_bbbb_cccc_dddd;
    const SAVED_XMM0: u128 = 0x1111_2222_3333_4444_5555_6666_7777_8888;
    engine.reg_write(Register::RCX, SAVED_RCX);
    engine.xmm_write(Register::XMM0, SAVED_XMM0);
    engine.cpu.rflags |= Flags::AF | Flags::PF | Flags::DF;
    engine.reg_write(Register::RAX, 0x1234_5678_0000_0000 | u64::from(eax));
    engine.reg_write(Register::RDX, 0x4321_8765_0000_0000 | u64::from(edx));

    engine
        .emu_start(CODE_BASE, CODE_BASE + CODE_LEN, 0, 0)
        .unwrap();

    assert!(
        engine.cpu.rflags.contains(Flags::DF),
        "comparison cleared DF"
    );
    match instr[3] {
        0x61 | 0x63 => {
            assert_eq!(
                engine.reg_read(Register::RCX) >> 32,
                0,
                "index must zero-extend ECX"
            );
            assert_eq!(engine.xmm_read(Register::XMM0), SAVED_XMM0);
        }
        0x60 | 0x62 => assert_eq!(engine.reg_read(Register::RCX), SAVED_RCX),
        _ => unreachable!("not a packed string comparison"),
    }
    (
        engine.reg_read(Register::RCX),
        engine.xmm_read(Register::XMM0),
        engine.cpu.rflags,
    )
}

#[target_feature(enable = "sse4.2")]
unsafe fn load(bytes: &[u8; 16]) -> __m128i {
    // SSE2 load: not covered by this fn's sse4.2 feature, so it needs the block.
    unsafe { _mm_loadu_si128(bytes.as_ptr() as *const __m128i) }
}

#[target_feature(enable = "sse4.2")]
unsafe fn to_u128(v: __m128i) -> u128 {
    let mut buf = [0u8; 16];
    // SSE2 store: not covered by this fn's sse4.2 feature, so it needs the block.
    unsafe { _mm_storeu_si128(buf.as_mut_ptr() as *mut __m128i, v) };
    u128::from_le_bytes(buf)
}

/// Host oracle for the implicit-length index form (PCMPISTRI):
/// (index, CF, ZF, SF, OF).
#[target_feature(enable = "sse4.2")]
unsafe fn host_istri<const IMM: i32>(a: __m128i, b: __m128i) -> (i32, bool, bool, bool, bool) {
    (
        _mm_cmpistri::<IMM>(a, b),
        _mm_cmpistrc::<IMM>(a, b) != 0,
        _mm_cmpistrz::<IMM>(a, b) != 0,
        _mm_cmpistrs::<IMM>(a, b) != 0,
        _mm_cmpistro::<IMM>(a, b) != 0,
    )
}

/// Host oracle for the explicit-length index form (PCMPESTRI).
#[target_feature(enable = "sse4.2")]
unsafe fn host_estri<const IMM: i32>(
    a: __m128i,
    la: i32,
    b: __m128i,
    lb: i32,
) -> (i32, bool, bool, bool, bool) {
    (
        _mm_cmpestri::<IMM>(a, la, b, lb),
        _mm_cmpestrc::<IMM>(a, la, b, lb) != 0,
        _mm_cmpestrz::<IMM>(a, la, b, lb) != 0,
        _mm_cmpestrs::<IMM>(a, la, b, lb) != 0,
        _mm_cmpestro::<IMM>(a, la, b, lb) != 0,
    )
}

/// Host oracle for the implicit-length mask form (PCMPISTRM):
/// (XMM0 as u128, CF, ZF, SF, OF).
#[target_feature(enable = "sse4.2")]
unsafe fn host_istrm<const IMM: i32>(a: __m128i, b: __m128i) -> (u128, bool, bool, bool, bool) {
    unsafe {
        (
            to_u128(_mm_cmpistrm::<IMM>(a, b)),
            _mm_cmpistrc::<IMM>(a, b) != 0,
            _mm_cmpistrz::<IMM>(a, b) != 0,
            _mm_cmpistrs::<IMM>(a, b) != 0,
            _mm_cmpistro::<IMM>(a, b) != 0,
        )
    }
}

/// Host oracle for the explicit-length mask form (PCMPESTRM).
#[target_feature(enable = "sse4.2")]
unsafe fn host_estrm<const IMM: i32>(
    a: __m128i,
    la: i32,
    b: __m128i,
    lb: i32,
) -> (u128, bool, bool, bool, bool) {
    unsafe {
        (
            to_u128(_mm_cmpestrm::<IMM>(a, la, b, lb)),
            _mm_cmpestrc::<IMM>(a, la, b, lb) != 0,
            _mm_cmpestrz::<IMM>(a, la, b, lb) != 0,
            _mm_cmpestrs::<IMM>(a, la, b, lb) != 0,
            _mm_cmpestro::<IMM>(a, la, b, lb) != 0,
        )
    }
}

/// The four flags PCMPxSTRx defines must match the host, and AF/PF must be
/// cleared (the SDM defines them as architecturally zero).
#[track_caller]
fn assert_flags(flags: Flags, cf: bool, zf: bool, sf: bool, of: bool, imm: i32) {
    assert_eq!(flags.contains(Flags::CF), cf, "CF, imm={imm:#04x}");
    assert_eq!(flags.contains(Flags::ZF), zf, "ZF, imm={imm:#04x}");
    assert_eq!(flags.contains(Flags::SF), sf, "SF, imm={imm:#04x}");
    assert_eq!(flags.contains(Flags::OF), of, "OF, imm={imm:#04x}");
    assert!(
        !flags.contains(Flags::AF),
        "AF must be clear, imm={imm:#04x}"
    );
    assert!(
        !flags.contains(Flags::PF),
        "PF must be clear, imm={imm:#04x}"
    );
}

/// PCMPISTRI: implicit-length index. remu64 == host.
macro_rules! check_istri {
    ($a:expr, $b:expr, $imm:literal) => {{
        let a = $a;
        let b = $b;
        let (ecx, _xmm, flags) = run([0x66, 0x0F, 0x3A, 0x63, 0xCA, $imm], a, b, 0, 0);
        let (want, cf, zf, sf, of) = unsafe { host_istri::<$imm>(load(&a), load(&b)) };
        assert_eq!(ecx as i32, want, "PCMPISTRI ECX, imm={:#04x}", $imm);
        assert_flags(flags, cf, zf, sf, of, $imm);
    }};
}

/// PCMPESTRI: explicit-length index. remu64 == host, same EAX/EDX.
macro_rules! check_estri {
    ($a:expr, $la:expr, $b:expr, $lb:expr, $imm:literal) => {{
        let a = $a;
        let b = $b;
        let la: i32 = $la;
        let lb: i32 = $lb;
        let (ecx, _xmm, flags) = run(
            [0x66, 0x0F, 0x3A, 0x61, 0xCA, $imm],
            a,
            b,
            la as u32,
            lb as u32,
        );
        let (want, cf, zf, sf, of) = unsafe { host_estri::<$imm>(load(&a), la, load(&b), lb) };
        assert_eq!(
            ecx as i32, want,
            "PCMPESTRI ECX, imm={:#04x}, la={}, lb={}",
            $imm, la, lb
        );
        assert_flags(flags, cf, zf, sf, of, $imm);
    }};
}

/// PCMPISTRM: implicit-length mask. remu64 == host.
macro_rules! check_istrm {
    ($a:expr, $b:expr, $imm:literal) => {{
        let a = $a;
        let b = $b;
        let (_ecx, xmm, flags) = run([0x66, 0x0F, 0x3A, 0x62, 0xCA, $imm], a, b, 0, 0);
        let (want, cf, zf, sf, of) = unsafe { host_istrm::<$imm>(load(&a), load(&b)) };
        assert_eq!(xmm, want, "PCMPISTRM XMM0, imm={:#04x}", $imm);
        assert_flags(flags, cf, zf, sf, of, $imm);
    }};
}

/// PCMPESTRM: explicit-length mask. remu64 == host, same EAX/EDX.
macro_rules! check_estrm {
    ($a:expr, $la:expr, $b:expr, $lb:expr, $imm:literal) => {{
        let a = $a;
        let b = $b;
        let la: i32 = $la;
        let lb: i32 = $lb;
        let (_ecx, xmm, flags) = run(
            [0x66, 0x0F, 0x3A, 0x60, 0xCA, $imm],
            a,
            b,
            la as u32,
            lb as u32,
        );
        let (want, cf, zf, sf, of) = unsafe { host_estrm::<$imm>(load(&a), la, load(&b), lb) };
        assert_eq!(
            xmm, want,
            "PCMPESTRM XMM0, imm={:#04x}, la={}, lb={}",
            $imm, la, lb
        );
        assert_flags(flags, cf, zf, sf, of, $imm);
    }};
}

// ---------------------------------------------------------------------------
// PCMPISTRI — the template, re-checked here against the host across every
// aggregation mode, both formats, both polarities, and the MSB-index bit.
// ---------------------------------------------------------------------------

#[test]
fn istri_all_modes() {
    if !host_has_sse42() {
        return;
    }
    let abc = padded(b"abc\0", 0xFF);
    let xbz = padded(b"xbz\0", 0xFF);
    let needle = padded(b"bc\0", 0xFF);
    let hay = padded(b"abcabc\0", 0xFF);
    let az = padded(b"az\0", 0xFF); // Ranges: the single pair 'a'..'z'.
    let mixed = padded(b"Hq9m\0", 0xFF);
    let disjoint_a = padded(b"abc\0", 0xFE);
    let disjoint_b = padded(b"xyz\0", 0xFD); // shares no byte with disjoint_a

    // Equal Any, byte, positive / negative / MSB-index.
    check_istri!(abc, xbz, 0x00);
    check_istri!(abc, xbz, 0x10);
    check_istri!(abc, xbz, 0x40);
    // Ranges, byte.
    check_istri!(az, mixed, 0x04);
    check_istri!(az, mixed, 0x14);
    // Equal Each, byte (identical and not).
    check_istri!(abc, abc, 0x08);
    check_istri!(abc, xbz, 0x08);
    // Equal Ordered (substring search), byte, positive / MSB.
    check_istri!(needle, hay, 0x0C);
    check_istri!(needle, hay, 0x4C);
    // IntRes2 == 0 → index is the element count (16).
    check_istri!(disjoint_a, disjoint_b, 0x00);

    // Word format (imm8[0]=1) across the modes.
    let w_abc = words(&[b'a' as u16, b'b' as u16, b'c' as u16]);
    let w_xbz = words(&[b'x' as u16, b'b' as u16, b'z' as u16]);
    check_istri!(w_abc, w_xbz, 0x01); // Equal Any, word
    check_istri!(w_abc, w_abc, 0x09); // Equal Each, word
    check_istri!(w_abc, w_xbz, 0x0D); // Equal Ordered, word
}

// ---------------------------------------------------------------------------
// PCMPESTRI — explicit lengths from EAX/EDX, including the saturation edges.
// ---------------------------------------------------------------------------

#[test]
fn estri_explicit_lengths() {
    if !host_has_sse42() {
        return;
    }
    // No embedded nulls, so only the explicit lengths bound the strings.
    let mut a = [0u8; 16];
    for (i, x) in a.iter_mut().enumerate() {
        *x = b'a' + i as u8; // "abcdefghijklmnop"
    }
    let mut b = [0u8; 16];
    for (i, x) in b.iter_mut().enumerate() {
        *x = b'c' + (i as u8 % 4); // repeating "cdef"
    }

    // A spread of explicit lengths, including > element count (saturates to 16),
    // negative (absolute value taken), i32::MIN (whose negation would overflow),
    // and zero.
    check_estri!(a, 3, b, 5, 0x00); // Equal Any
    check_estri!(a, 16, b, 16, 0x00);
    check_estri!(a, 100, b, 40, 0x00); // both saturate to 16
    check_estri!(a, -3, b, -5, 0x00); // |len| = 3, 5
    check_estri!(a, i32::MIN, b, 8, 0x00); // |MIN| saturates to 16
    check_estri!(a, 0, b, 6, 0x00); // empty src1
    check_estri!(a, 6, b, 0, 0x00); // empty src2

    // Same length spread under the other aggregation modes and negation.
    check_estri!(a, 4, b, 8, 0x04); // Ranges
    check_estri!(a, 8, b, 8, 0x08); // Equal Each
    check_estri!(a, 2, b, 12, 0x0C); // Equal Ordered
    check_estri!(a, 5, b, 7, 0x10); // Equal Any, negated
    check_estri!(a, 5, b, 7, 0x40); // Equal Any, MSB index

    // Word format with explicit lengths (counts are elements, max 8).
    let wa = words(&[10, 20, 30, 40, 50, 60, 70, 80]);
    let wb = words(&[30, 40, 99, 20, 10, 60, 1, 2]);
    check_estri!(wa, 3, wb, 5, 0x01); // Equal Any, word
    check_estri!(wa, 100, wb, 100, 0x01); // saturate to 8
    check_estri!(wa, -2, wb, 6, 0x09); // Equal Each, word, |len|=2
    check_estri!(wa, 4, wb, 8, 0x0D); // Equal Ordered, word
}

// ---------------------------------------------------------------------------
// PCMPISTRM / PCMPESTRM — mask output to XMM0, both the bit-mask (imm8[6]=0)
// and expanded-mask (imm8[6]=1) forms, at byte and word formats.
// ---------------------------------------------------------------------------

#[test]
fn istrm_bit_and_expanded_masks() {
    if !host_has_sse42() {
        return;
    }
    let abc = padded(b"abc\0", 0xFF);
    let xbz = padded(b"xbz\0", 0xFF);
    let needle = padded(b"bc\0", 0xFF);
    let hay = padded(b"abcabc\0", 0xFF);

    // Bit mask (imm8[6]=0): IntRes2 zero-extended into XMM0's low bits.
    check_istrm!(abc, xbz, 0x00); // Equal Any
    check_istrm!(abc, abc, 0x08); // Equal Each
    check_istrm!(needle, hay, 0x0C); // Equal Ordered
    check_istrm!(abc, xbz, 0x10); // negated

    // Expanded mask (imm8[6]=1): per-element all-ones / all-zero.
    check_istrm!(abc, xbz, 0x40); // Equal Any, expanded byte
    check_istrm!(abc, abc, 0x48); // Equal Each, expanded byte
    check_istrm!(needle, hay, 0x4C); // Equal Ordered, expanded byte
    check_istrm!(abc, xbz, 0x50); // negated, expanded

    // Word format, both output forms.
    let w_abc = words(&[b'a' as u16, b'b' as u16, b'c' as u16]);
    let w_xbz = words(&[b'x' as u16, b'b' as u16, b'z' as u16]);
    check_istrm!(w_abc, w_xbz, 0x01); // bit mask, word
    check_istrm!(w_abc, w_xbz, 0x41); // expanded mask, word
    check_istrm!(w_abc, w_abc, 0x49); // Equal Each, expanded word
}

#[test]
fn estrm_bit_and_expanded_masks() {
    if !host_has_sse42() {
        return;
    }
    let mut a = [0u8; 16];
    for (i, x) in a.iter_mut().enumerate() {
        *x = b'a' + i as u8;
    }
    let mut b = [0u8; 16];
    for (i, x) in b.iter_mut().enumerate() {
        *x = b'c' + (i as u8 % 4);
    }

    // Bit mask, byte, with a spread of explicit lengths incl. saturation/negative.
    check_estrm!(a, 6, b, 8, 0x00);
    check_estrm!(a, 100, b, 40, 0x00); // saturate
    check_estrm!(a, -4, b, 5, 0x08); // Equal Each, |len|=4
    check_estrm!(a, 3, b, 10, 0x0C); // Equal Ordered
    check_estrm!(a, 6, b, 8, 0x10); // negated

    // Expanded mask, byte.
    check_estrm!(a, 6, b, 8, 0x40);
    check_estrm!(a, i32::MIN, b, 9, 0x40); // saturate, expanded
    check_estrm!(a, 5, b, 7, 0x48); // Equal Each, expanded
    check_estrm!(a, 4, b, 12, 0x4C); // Equal Ordered, expanded

    // Word format, explicit lengths, both output forms.
    let wa = words(&[10, 20, 30, 40, 50, 60, 70, 80]);
    let wb = words(&[30, 40, 99, 20, 10, 60, 1, 2]);
    check_estrm!(wa, 4, wb, 6, 0x01); // bit mask, word
    check_estrm!(wa, 4, wb, 6, 0x41); // expanded mask, word
    check_estrm!(wa, 100, wb, 100, 0x49); // Equal Each, expanded word, saturate
}

/// The same element bits can describe an ordered signed range (-2..=1)
/// or an empty unsigned range (MAX-1..=1). Explicit forms must also count
/// a zero element as data when it falls inside the declared length.
#[test]
fn ranges_across_zero_distinguish_signed_and_unsigned_elements() {
    if !host_has_sse42() {
        return;
    }
    let limits = padded(&[0xfe, 1], 0);
    let input = padded(&[0x80, 0xff, 1, 0, 2], 0);
    check_istri!(limits, input, 0x04);
    check_istri!(limits, input, 0x06);
    check_istrm!(limits, input, 0x44);
    check_istrm!(limits, input, 0x46);
    check_estri!(limits, 2, input, 5, 0x04);
    check_estri!(limits, 2, input, 5, 0x06);
    check_estrm!(limits, 2, input, 5, 0x34);
    check_estrm!(limits, 2, input, 5, 0x36);

    let limits = words(&[0xfffe, 1]);
    let input = words(&[0x8000, 0xffff, 1, 0, 2]);
    check_istri!(limits, input, 0x05);
    check_istri!(limits, input, 0x07);
    check_istrm!(limits, input, 0x45);
    check_istrm!(limits, input, 0x47);
    check_estri!(limits, 2, input, 5, 0x05);
    check_estri!(limits, 2, input, 5, 0x07);
    check_estrm!(limits, 2, input, 5, 0x35);
    check_estrm!(limits, 2, input, 5, 0x37);
}

/// Each XMM input contains at most sixteen elements. Once the code and decoder
/// are warm, repeating the register operation must not allocate lane storage.
#[test]
fn warmed_packed_comparisons_do_not_allocate_temporary_lanes() {
    const START: u64 = 0x1000;
    const N: usize = 64;
    for opcode in [0x60, 0x61, 0x62, 0x63] {
        for control in [0x00, 0x07, 0x38, 0x4d] {
            let code = [0x66, 0x0f, 0x3a, opcode, 0xca, control].repeat(N);
            let end = START + code.len() as u64;
            let mut e = Engine::new(EngineMode::Mode64);
            e.memory
                .map(START, 4096, Permission::READ | Permission::EXEC)
                .unwrap();
            e.memory.write_code(START, &code).unwrap();
            e.xmm_write(Register::XMM1, u128::from_le_bytes(*b"abcxyz01234hello"));
            e.xmm_write(Register::XMM2, u128::from_le_bytes(*b"12hello34abcxyz5"));
            e.reg_write(Register::EAX, 11);
            e.reg_write(Register::EDX, 15);
            e.emu_start(START, end, 0, N + 1).unwrap();
            let (result, cost) = allocation_count::spent(|| e.emu_start(START, end, 0, N + 1));
            result.unwrap();
            assert_eq!(e.reg_read(Register::RIP), end);
            assert_eq!(
                (cost.allocations, cost.bytes, cost.page_sized),
                (0, 0, 0),
                "temporary allocation: opcode={opcode:#x}, control={control:#x}"
            );
        }
    }
}

// Mode32 uses [ESI] for the memory form. Poison XMM2 in that case so that
// taking the register path cannot accidentally pass with the same operand.
fn run_guest32(
    mut instr: [u8; 6],
    a: [u8; 16],
    b: [u8; 16],
    eax: u32,
    edx: u32,
    memory: bool,
) -> (u64, u128, Flags) {
    let mut e = Engine::new(EngineMode::Mode32);
    const IP: u64 = 0x1000;
    const DATA: u64 = 0x3040;
    e.memory.map(IP, 0x1000, Permission::ALL).unwrap();
    e.memory
        .map(0x3000, 0x1000, Permission::READ | Permission::WRITE)
        .unwrap();
    if memory {
        instr[4] = 0x0e;
    }
    e.memory.write(IP, &instr).unwrap();
    e.memory.write(DATA, &b).unwrap();
    e.reg_write(Register::ESI, DATA);
    e.reg_write(Register::EAX, u64::from(eax));
    e.reg_write(Register::EDX, u64::from(edx));
    e.reg_write(Register::ECX, 0xaffa_beef);
    e.xmm_write(Register::XMM0, u128::MAX - 5);
    e.xmm_write(Register::XMM1, u128::from_le_bytes(a));
    e.xmm_write(
        Register::XMM2,
        if memory {
            !u128::from_le_bytes(b)
        } else {
            u128::from_le_bytes(b)
        },
    );
    e.cpu.rflags |= Flags::DF | Flags::AF | Flags::PF;
    e.emu_start(IP, IP + 6, 0, 0).unwrap();
    assert_eq!(e.reg_read(Register::RIP), IP + 6);
    assert!(e.cpu.rflags.contains(Flags::DF));
    let ecx = e.reg_read(Register::ECX);
    let xmm = e.xmm_read(Register::XMM0);
    if instr[3] & 1 == 1 {
        assert_eq!(xmm, u128::MAX - 5)
    } else {
        assert_eq!(ecx, 0xaffa_beef)
    }
    (ecx, xmm, e.cpu.rflags)
}

fn check_guest32_inputs<const I: i32>() {
    let a0 = *b"ababa01234567890";
    let b0 = *b"xyz000ababa1111x";
    let a1 = [
        0x80, 0x7f, 0xff, 1, 0, 9, 0, 0x80, 0xfe, 3, 1, 2, 4, 0xf0, 0xc0, 7,
    ];
    let b1 = [
        0, 1, 0xff, 2, 0x80, 0x7f, 3, 0, 0, 8, 9, 10, 0x81, 0x82, 0xfe, 0xb0,
    ];
    let mut edge = [b'x'; 16];
    edge[15] = b'a';
    for (a, b, la, lb) in [
        (a0, b0, 16, 16),
        (a1, b1, 4, 9),
        (b1, a1, -6, -3),
        (a0, edge, i32::MIN, 16),
        ([0; 16], b0, 0, 7),
        (a0, [0; 16], 7, 0),
    ] {
        let (va, vb) = unsafe { (load(&a), load(&b)) };
        for memory in [false, true] {
            for op in [0x60, 0x61, 0x62, 0x63] {
                let (ecx, xmm, flags) = run_guest32(
                    [0x66, 0x0f, 0x3a, op, 0xca, I as u8],
                    a,
                    b,
                    la as u32,
                    lb as u32,
                    memory,
                );
                let (expected, cf, zf, sf, of) = unsafe {
                    match op {
                        0x60 => host_estrm::<I>(va, la, vb, lb),
                        0x62 => host_istrm::<I>(va, vb),
                        _ => {
                            let (idx, c, z, s, o) = if op == 0x61 {
                                host_estri::<I>(va, la, vb, lb)
                            } else {
                                host_istri::<I>(va, vb)
                            };
                            (idx as u128, c, z, s, o)
                        }
                    }
                };
                let observed = if op & 1 == 1 { ecx as u128 } else { xmm };
                assert_eq!(
                    observed, expected,
                    "control={I:#x} opcode={op:#x} memory={memory} lengths={la}/{lb}"
                );
                assert_flags(flags, cf, zf, sf, of, I);
            }
        }
    }
}

#[test]
fn guest32_register_and_memory_text_comparisons_match_the_host() {
    if !host_has_sse42() {
        return;
    }
    check_guest32_inputs::<0x04>();
    check_guest32_inputs::<0x47>();
    check_guest32_inputs::<0x1a>();
    check_guest32_inputs::<0x7c>();
}
