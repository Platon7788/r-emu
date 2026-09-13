//! The `0x67` address-size override, in every mode it changes something.
//!
//! # What this file pins, and why it is a file rather than a roster row
//!
//! An address-size override is one prefix byte that moves the width at which
//! `base + index*scale + disp` wraps: 64→32 in long mode, 32→16 outside it.
//! Until `docs/plans/dual-architecture.md` task 4B.2 landed, this engine read
//! that width off `Instruction::code_size()` — the *decoder's bitness* — so the
//! prefix changed which registers were read and nothing else. In Mode64 a
//! `67`-prefixed address was never wrapped; in Mode32 it was wrapped at 32 bits
//! where the architecture wraps at 16.
//!
//! The defect was found twice from opposite ends and written down twice before
//! it was fixed: `engine.rs`'s own doc comment carried the worked example, and
//! `tests/differential/encoding_fuzz.rs` — which starts from random bytes
//! rather than from a list — rediscovered it as its largest class, about
//! sixty-six divergences in twenty-four thousand draws.
//!
//! **The sampler is what proves the fix against silicon; this file is what says
//! the rule.** A sampler finds the case at random and reports bytes; a named
//! case states which address the architecture computes and would still be here
//! if the sampler were deleted. Both matter, and they catch different
//! regressions: a predicate that stops matching leaves the sampler green.
//!
//! # The one thing here that no host can check
//!
//! Every Mode64 case below is also measured on the processor by the encoding
//! sampler. The Mode32 cases are **not**, and cannot be: a 16-bit effective
//! address is by construction below 64 KiB, and Windows reserves the whole
//! first 64 KiB of every process's address space — so the compatibility-mode
//! excursion in `tests/differential/mode32.rs` has nowhere to point such an
//! access. Those cases are read off the SDM's rule (Vol. 1 §3.7.5: the
//! effective address is computed modulo the address size, then zero-extended)
//! and are honest about being derived rather than observed.

use remu64::{Engine, EngineMode, Permission, Register, memory::MemoryTrait as _};

/// Where the code under test is written in every case below.
const CODE: u64 = 0x1000;

/// The byte pattern at the address the architecture computes.
const WANTED: u32 = 0xA11_600D;
/// The byte pattern at the address an *unwrapped* computation reaches, where
/// one can be mapped at all. A test that reads this has not faulted — it has
/// quietly read the wrong table, which is the failure mode worth separating
/// from "unmapped".
const DECOY: u32 = 0xDEAD_BEEF;

fn engine_for(mode: EngineMode) -> Engine<remu64::OwnedMemory> {
    let mut engine = Engine::new(mode);
    // Low page: holds WANTED at +8, and is where every wrapped address lands.
    engine.memory.map(0x0000, 0x1000, Permission::ALL).unwrap();
    // Code.
    engine.memory.map(CODE, 0x1000, Permission::ALL).unwrap();
    // Scratch tables for the XLAT cases.
    engine.memory.map(0x2000, 0x1000, Permission::ALL).unwrap();
    engine.memory.write_u32(0x8, WANTED).unwrap();
    engine
}

fn run(engine: &mut Engine<remu64::OwnedMemory>, code: &[u8], count: usize) {
    engine.memory.write(CODE, code).unwrap();
    engine.emu_start(CODE, 0, 0, count).unwrap();
}

// ---------------------------------------------------------------------------
// Mode64: the prefix wraps at 4 GiB. This is 4B.2's written gate case.
// ---------------------------------------------------------------------------

/// `mov rax, 0xFFFFFFF8` then `67 8B 40 10` — `mov eax,[eax+10h]`.
///
/// The 32-bit effective address is `0xFFFFFFF8 + 0x10 = 0x1_0000_0008` before
/// the wrap and `0x8` after it. This is the sequence `docs/plans/dual-architecture.md`
/// task 4B.2 names as its gate, and the one `engine.rs`'s doc comment carried
/// as the measurement of the defect: before the fix it returned
/// `UnmappedMemory { address: 0x1_0000_0008 }`.
#[test]
fn mode64_a_67_prefixed_address_wraps_at_four_gibibytes() {
    let mut engine = engine_for(EngineMode::Mode64);
    let code = [
        // mov rax, 0xFFFFFFF8
        0x48, 0xB8, 0xF8, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, //
        // 67 mov eax,[eax+10h]
        0x67, 0x8B, 0x40, 0x10,
    ];
    run(&mut engine, &code, 2);
    assert_eq!(engine.reg_read(Register::EAX), u64::from(WANTED));
}

/// The same missing wrap, on the one encoding that *returns* the address
/// instead of dereferencing it.
///
/// `LEA` accesses no memory, so the defect could not surface as
/// `UnmappedMemory` here — it surfaced as a wrong register, which is how the
/// encoding sampler had to classify it separately (`lea rdx,[r13d+r11d*8+...]`
/// in its report). A fix checked only against faults would have left this half
/// open.
#[test]
fn mode64_lea_returns_the_wrapped_address_not_the_unwrapped_one() {
    let mut engine = engine_for(EngineMode::Mode64);
    let code = [
        // mov rax, 0xFFFFFFF8
        0x48, 0xB8, 0xF8, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, //
        // 67 lea rdx,[eax+10h]
        0x67, 0x48, 0x8D, 0x50, 0x10,
    ];
    run(&mut engine, &code, 2);
    assert_eq!(engine.reg_read(Register::RDX), 0x8);
}

/// A 64-bit address is still not wrapped: the same two instructions without the
/// prefix must reach `0x1_0000_0008` and fault.
///
/// Without this, a fix that masked everything at 32 bits would pass the two
/// cases above and silently truncate every ordinary 64-bit access.
#[test]
fn mode64_without_the_prefix_the_address_is_not_wrapped() {
    let mut engine = engine_for(EngineMode::Mode64);
    let code = [
        // mov rax, 0xFFFFFFF8
        0x48, 0xB8, 0xF8, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, //
        // mov eax,[rax+10h]
        0x8B, 0x40, 0x10,
    ];
    engine.memory.write(CODE, &code).unwrap();
    let err = engine.emu_start(CODE, 0, 0, 2).unwrap_err();
    let text = format!("{err:?}");
    assert!(
        text.contains("4294967304"),
        "expected the unwrapped 0x1_0000_0008 in the error, got {text}"
    );
}

/// A displacement-only operand has no base and no index, so there is no
/// register class to read and `address_size_bits` falls back to `code_size()`.
///
/// That fallback is safe because iced has already applied the address size to
/// the displacement itself, and this case is the executable form of that
/// claim: the same eight displacement bytes reach **two different pages**
/// depending on one prefix byte, with no masking of ours involved.
///
/// * `8B 04 25 00 00 FF FF` — disp32 sign-extended to `0xFFFF_FFFF_FFFF_0000`.
/// * `67 8B 04 25 00 00 FF FF` — disp32 zero-extended to `0x0000_0000_FFFF_0000`.
#[test]
fn mode64_a_displacement_only_operand_keeps_the_extension_iced_applied() {
    let top = 0xFFFF_FFFF_FFFF_0000u64;
    let low = 0x0000_0000_FFFF_0000u64;

    let mut engine = engine_for(EngineMode::Mode64);
    engine.memory.map(top, 0x1000, Permission::ALL).unwrap();
    engine.memory.map(low, 0x1000, Permission::ALL).unwrap();
    engine.memory.write_u32(top, WANTED).unwrap();
    engine.memory.write_u32(low, DECOY).unwrap();

    // mov eax,[0FFFFFFFFFFFF0000h]
    run(&mut engine, &[0x8B, 0x04, 0x25, 0x00, 0x00, 0xFF, 0xFF], 1);
    assert_eq!(engine.reg_read(Register::EAX), u64::from(WANTED));

    // 67 mov eax,[0FFFF0000h]
    run(
        &mut engine,
        &[0x67, 0x8B, 0x04, 0x25, 0x00, 0x00, 0xFF, 0xFF],
        1,
    );
    assert_eq!(engine.reg_read(Register::EAX), u64::from(DECOY));
}

// ---------------------------------------------------------------------------
// Mode32: the prefix wraps at 64 KiB. No host oracle reaches these — see the
// module comment.
// ---------------------------------------------------------------------------

/// `67 8B 47 10` in 32-bit code is `mov eax,[bx+10h]`, and a 16-bit effective
/// address wraps at 64 KiB.
///
/// With `EBX = 0x1_FFF8`, the architecture reads `[(0xFFF8 + 0x10) & 0xFFFF]`
/// = `[0x8]`. Before 4B.2 the engine masked at 32 bits — and, because it also
/// read `BX` rather than `EBX` for the base, landed on `0x10008`. A page is
/// mapped there carrying `DECOY` precisely so the old behaviour is a **wrong
/// answer** rather than a fault: an assertion that only distinguished mapped
/// from unmapped would not have separated the two.
#[test]
fn mode32_a_67_prefixed_address_wraps_at_sixty_four_kibibytes() {
    let mut engine = engine_for(EngineMode::Mode32);
    engine.memory.map(0x10000, 0x1000, Permission::ALL).unwrap();
    engine.memory.write_u32(0x10008, DECOY).unwrap();

    let code = [
        // mov ebx, 0x0001FFF8
        0xBB, 0xF8, 0xFF, 0x01, 0x00, //
        // 67 mov eax,[bx+10h]
        0x67, 0x8B, 0x47, 0x10,
    ];
    run(&mut engine, &code, 2);
    assert_eq!(engine.reg_read(Register::EAX), u64::from(WANTED));
}

/// Without the prefix, 32-bit code still wraps at 4 GiB and not at 64 KiB.
///
/// The guard against over-correcting: `mov eax,[ebx+10h]` with
/// `EBX = 0xFFFFFFF8` reads `[0x8]`, and a mask applied at 16 bits would read
/// it too — so the decoy at `0x10008` is what separates the two, by being the
/// address a 16-bit *non*-wrap would reach. The case that matters is the pair.
#[test]
fn mode32_without_the_prefix_the_address_wraps_at_four_gibibytes() {
    let mut engine = engine_for(EngineMode::Mode32);
    let code = [
        // mov ebx, 0xFFFFFFF8
        0xBB, 0xF8, 0xFF, 0xFF, 0xFF, //
        // mov eax,[ebx+10h]
        0x8B, 0x43, 0x10,
    ];
    run(&mut engine, &code, 2);
    assert_eq!(engine.reg_read(Register::EAX), u64::from(WANTED));
}

// ---------------------------------------------------------------------------
// XLAT — task 4B.3, which depended on 4B.2 and is small once it has it.
// ---------------------------------------------------------------------------

/// `XLAT` in Mode64 with a `67` prefix reads `EBX`, not `RBX`.
///
/// The handler used to discard the instruction entirely and read
/// `read_reg(Register::RBX)` with a `TODO` about the other modes, so the base
/// was the full 64-bit register in every mode. With `RBX = 0x1_0000_2000` the
/// architecture reads `[0x2000 + AL]` and the old code read
/// `[0x1_0000_2000 + AL]`, which is not mapped here.
#[test]
fn mode64_xlat_under_a_67_prefix_reads_ebx() {
    let mut engine = engine_for(EngineMode::Mode64);
    engine
        .memory
        .write(0x2000, &[0x10, 0x20, 0x30, 0x40])
        .unwrap();
    engine.reg_write(Register::RBX, 0x1_0000_2000);

    // mov al, 3 ; 67 xlatb
    run(&mut engine, &[0xB0, 0x03, 0x67, 0xD7], 2);
    assert_eq!(engine.reg_read(Register::AL), 0x40);
}

/// `XLAT` in Mode32 reads `EBX`, and the upper half of `RBX` is not part of the
/// address.
///
/// Nothing in 32-bit code can set those bits, but `rdex` hands the engine a
/// register file it did not write itself, and the old handler read all
/// sixty-four bits in every mode.
#[test]
fn mode32_xlat_reads_ebx_rather_than_rbx() {
    let mut engine = engine_for(EngineMode::Mode32);
    engine
        .memory
        .write(0x2000, &[0x10, 0x20, 0x30, 0x40])
        .unwrap();
    engine.reg_write(Register::RBX, 0x1_0000_2000);

    // mov al, 2 ; xlatb
    run(&mut engine, &[0xB0, 0x02, 0xD7], 2);
    assert_eq!(engine.reg_read(Register::AL), 0x30);
}

/// `XLAT` through a segment prefix adds the segment base.
///
/// The third thing the old handler could not express: it computed
/// `RBX + AL` and never asked the instruction about a prefix, so `64 D7`
/// (`FS:`) read the same byte as `D7`.
#[test]
fn mode64_xlat_through_fs_adds_the_segment_base() {
    let mut engine = engine_for(EngineMode::Mode64);
    engine
        .memory
        .write(0x2000, &[0x10, 0x20, 0x30, 0x40])
        .unwrap();
    engine.reg_write(Register::RBX, 0x1000);
    engine.set_fs_base(0x1000);

    // mov al, 1 ; fs xlatb  -> [fs_base + RBX + 1] = [0x2001]
    run(&mut engine, &[0xB0, 0x01, 0x64, 0xD7], 2);
    assert_eq!(engine.reg_read(Register::AL), 0x20);
}

// ---------------------------------------------------------------------------
// The VSIB path, which had its own copy of the defect.
// ---------------------------------------------------------------------------

/// `VPGATHERDD` under a `67` prefix wraps its per-element addresses at 4 GiB.
///
/// `avx2_integer.rs` carried a private `addr_bits` whose doc comment said it
/// "mirrors `effective_address`" — and it did, including reading
/// `inst.code_size()`. It now calls the same `address_size_bits`, which is what
/// makes the sentence true.
///
/// Encoding: `67 C4 E2 61 90 0C 90` — VEX.128.66.0F38.W0 90 /r,
/// `vpgatherdd xmm1,[eax+xmm2*4],xmm3`, with the address-size override making
/// the base `EAX`. `EAX = 0xFFFFFFF8`, index element 0 = `2`, scale 4, so the
/// address is `0xFFFFFFF8 + 8 = 0x1_0000_0000` before the wrap and `0x0` after
/// it.
#[test]
fn mode64_a_67_prefixed_gather_wraps_at_four_gibibytes() {
    let mut engine = engine_for(EngineMode::Mode64);
    engine.memory.write_u32(0x0, WANTED).unwrap();

    engine.reg_write(Register::RAX, 0xFFFF_FFF8);
    // One active element: index 2, and a mask whose lane 0 high bit is set.
    engine.xmm_write(Register::XMM2, 2);
    engine.xmm_write(Register::XMM3, 0x8000_0000);
    engine.xmm_write(Register::XMM1, 0);

    run(&mut engine, &[0x67, 0xC4, 0xE2, 0x61, 0x90, 0x0C, 0x90], 1);
    assert_eq!(
        engine.xmm_read(Register::XMM1) & 0xFFFF_FFFF,
        u128::from(WANTED)
    );
}
