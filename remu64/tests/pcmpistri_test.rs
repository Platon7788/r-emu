//! PCMPISTRI (66 0F 3A 63 /r ib) — hand-verified against the Intel SDM.
//!
//! Each case builds two 16-byte operands in memory, loads them into XMM0/XMM1
//! with MOVDQA, executes PCMPISTRI xmm0, xmm1, imm8, and reads back RCX and the
//! flags it defines. The expected values below are worked out by hand from the
//! SDM's IntRes1/IntRes2 algorithm, not from the emulator's own output.

use remu64::{Engine, EngineMode, Flags, Permission, Register, memory::MemoryTrait as _};

/// Assemble `movdqa xmm0, [rip+..]; movdqa xmm1, [rip+..]; pcmpistri xmm0, xmm1, imm8`
/// with `a` and `b` placed immediately after the code, execute it, and return
/// the resulting RCX and RFLAGS.
fn run_pcmpistri(a: [u8; 16], b: [u8; 16], imm8: u8) -> (u64, Flags) {
    const CODE_BASE: u64 = 0x1000;
    const CODE_LEN: u64 = 8 + 8 + 6;
    // Rounded up to the next 16-byte boundary rather than placed flush against
    // the code: `MOVDQA` raises `#GP(0)` on a memory operand that is not
    // 16-byte aligned, and `CODE_BASE + CODE_LEN` is `0x1016`. The stub these
    // cases build would fault on real silicon, and since the engine raises
    // that fault it faults here too. See `tests/differential/faults.rs`.
    let a_addr = (CODE_BASE + CODE_LEN).next_multiple_of(16);
    let b_addr = a_addr + 16;

    let mut code = Vec::new();
    // movdqa xmm0, [rip+disp32] at CODE_BASE, next RIP = CODE_BASE+8
    code.extend_from_slice(&[0x66, 0x0F, 0x6F, 0x05]);
    code.extend_from_slice(&((a_addr as i64 - (CODE_BASE + 8) as i64) as i32).to_le_bytes());
    // movdqa xmm1, [rip+disp32] at CODE_BASE+8, next RIP = CODE_BASE+16
    code.extend_from_slice(&[0x66, 0x0F, 0x6F, 0x0D]);
    code.extend_from_slice(&((b_addr as i64 - (CODE_BASE + 16) as i64) as i32).to_le_bytes());
    // pcmpistri xmm0, xmm1, imm8
    code.extend_from_slice(&[0x66, 0x0F, 0x3A, 0x63, 0xC1, imm8]);
    assert_eq!(code.len() as u64, CODE_LEN);

    let mut engine = Engine::new(EngineMode::Mode64);
    engine.memory.map(0x1000, 0x1000, Permission::ALL).unwrap();
    engine.memory.write(CODE_BASE, &code).unwrap();
    engine.memory.write(a_addr, &a).unwrap();
    engine.memory.write(b_addr, &b).unwrap();
    engine.reg_write(Register::RIP, CODE_BASE);

    engine
        .emu_start(CODE_BASE, CODE_BASE + CODE_LEN, 0, 0)
        .unwrap();

    (engine.reg_read(Register::RCX), engine.cpu.rflags)
}

/// Pad a short byte sequence out to 16 bytes with `filler`.
fn padded(bytes: &[u8], filler: u8) -> [u8; 16] {
    let mut out = [filler; 16];
    out[..bytes.len()].copy_from_slice(bytes);
    out
}

/// Equal Any (imm8 = 0x00: fmt=unsigned byte, agg=Equal Any, polarity=positive,
/// LSB index). `b[1]='b'` is the only byte of `b` that appears anywhere in
/// `a`'s valid prefix "abc", so bit 1 of IntRes1 is the only bit set.
#[test]
fn equal_any_lsb_index() {
    // "abc\0", padding must not collide with {'a','b','c'}.
    let a = padded(b"abc\0", 0xFF);
    // "xbz\0", padding must not collide with {'a','b','c'} either.
    let b = padded(b"xbz\0", 0xFF);

    let (rcx, flags) = run_pcmpistri(a, b, 0x00);

    assert_eq!(rcx, 1, "b[1]='b' is the only match, at the lowest index");
    assert!(flags.contains(Flags::CF), "IntRes2 is nonzero");
    assert!(
        flags.contains(Flags::ZF),
        "b contains a null within its window"
    );
    assert!(
        flags.contains(Flags::SF),
        "a contains a null within its window"
    );
}

/// Equal Ordered / substring search (imm8 = 0x0C). Needle "bc" first matches
/// haystack "abcabc" at offset 1 (`b[1..3] == "bc"`), and again at offset 4
/// (`b[4..6] == "bc"`); the LSB-index result is the lower of the two.
#[test]
fn equal_ordered_substring_search() {
    let a = padded(b"bc\0", 0xFF);
    let b = padded(b"abcabc\0", 0xFF);

    let (rcx, flags) = run_pcmpistri(a, b, 0x0C);

    assert_eq!(rcx, 1, "first substring match is at offset 1");
    assert!(flags.contains(Flags::CF));
    assert!(
        flags.contains(Flags::ZF),
        "b='abcabc' has a null within its window"
    );
    assert!(
        flags.contains(Flags::SF),
        "a='bc' has a null within its window"
    );
    // IntRes2 bit 0 is not set (offset 0 is not a match), so OF is clear.
    assert!(!flags.contains(Flags::OF));
}

/// Equal Each (imm8 = 0x08) on two identical implicit-length strings. Every
/// position compares equal (either both strings are still live and their bytes
/// match, or both have already ended, which SDM Equal Each counts as a match
/// too) so IntRes1 is all-ones over the 16-byte window. With positive polarity
/// and LSB-index selection, the least-significant set bit is bit 0, so
/// ECX = 0 — *not* the string length, which is the intuitive but wrong guess.
#[test]
fn equal_each_identical_strings() {
    let a = padded(b"ab\0", 0xAA);
    let b = padded(b"ab\0", 0xAA);

    let (rcx, flags) = run_pcmpistri(a, b, 0x08);

    assert_eq!(
        rcx, 0,
        "IntRes1 is all-ones for identical strings, so the LSB-index result is bit 0"
    );
    assert!(flags.contains(Flags::CF));
    assert!(flags.contains(Flags::ZF));
    assert!(flags.contains(Flags::SF));
    assert!(flags.contains(Flags::OF), "IntRes2 bit 0 is set");
}

/// The same Equal Any inputs as `equal_any_lsb_index`, but with polarity bit 4
/// set (imm8 = 0x10): IntRes2 is the bitwise complement of the positive-mode
/// IntRes1 over the 16-bit window, which flips both the reported index and OF
/// (bit 0 goes from clear to set) while CF stays set either way, since both
/// IntRes1=0x0002 and its complement 0xFFFD are nonzero.
#[test]
fn negative_polarity_flips_the_result() {
    let a = padded(b"abc\0", 0xFF);
    let b = padded(b"xbz\0", 0xFF);

    let (positive_rcx, positive_flags) = run_pcmpistri(a, b, 0x00);
    let (negative_rcx, negative_flags) = run_pcmpistri(a, b, 0x10);

    assert_eq!(positive_rcx, 1);
    assert!(
        !positive_flags.contains(Flags::OF),
        "bit 0 of 0x0002 is clear"
    );

    assert_eq!(
        negative_rcx, 0,
        "complementing 0x0002 sets bit 0, so the new LSB match is index 0"
    );
    assert!(
        negative_flags.contains(Flags::OF),
        "bit 0 of the complement 0xFFFD is set"
    );
    assert!(
        positive_flags.contains(Flags::CF) && negative_flags.contains(Flags::CF),
        "both IntRes2 values are nonzero, so CF is set in both runs"
    );
    assert_ne!(
        positive_rcx, negative_rcx,
        "polarity must actually change the reported index"
    );
}

/// ZF must come from xmm2/src2 and SF from xmm1/src1 — the exact assignment
/// the old implementation had backwards. `a` (xmm1) is 16 bytes with no null
/// anywhere in its window (La=16, so SF must be *clear*); `b` (xmm2) has a
/// null at index 8 (Lb=8, so ZF must be *set*). The two strings share no byte
/// values, so IntRes1 is all-zero regardless of aggregation mode, which keeps
/// this test about the flag assignment rather than the comparison result.
#[test]
fn zf_and_sf_are_not_swapped() {
    let mut a = [0u8; 16];
    for (i, byte) in a.iter_mut().enumerate() {
        *byte = (i + 1) as u8; // 0x01..=0x10, no zero byte anywhere
    }
    let mut b = [0xEEu8; 16];
    for (i, byte) in b.iter_mut().enumerate().take(8) {
        *byte = 0x21 + i as u8; // 0x21..=0x28, disjoint from a's byte values
    }
    b[8] = 0x00; // Lb = 8

    let (rcx, flags) = run_pcmpistri(a, b, 0x00); // Equal Any, positive, LSB

    assert_eq!(rcx, 16, "no byte of a and b coincide, so IntRes2 is zero");
    assert!(!flags.contains(Flags::CF));
    assert!(
        flags.contains(Flags::ZF),
        "ZF must reflect xmm2/src2 (b), which has a null within its window"
    );
    assert!(
        !flags.contains(Flags::SF),
        "SF must reflect xmm1/src1 (a), which has no null in its 16-byte window"
    );
}
