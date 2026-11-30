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

/// In long mode the decoder resolves both RIP-relative and addr32 EIP-relative
/// displacements against the end of *this* instruction. Exercise relocation,
/// signed displacements and wraparound, with no host memory at the guest PC.
#[test]
fn ip_relative_lea_uses_next_ip_once_at_both_address_widths() {
    for pc in [0x1_0000_0020u64, 0x1_ffff_ffd0] {
        for disp in [-128i32, 0, 128] {
            for addr32 in [false, true] {
                let mut e = Engine::new(EngineMode::Mode64);
                e.memory.map(pc & !0xfff, 4096, Permission::ALL).unwrap();
                let mut code = Vec::new();
                if addr32 {
                    code.push(0x67);
                }
                code.extend([0x48, 0x8d, 0x05]); // lea rax,[eip/rip + disp32]
                code.extend(disp.to_le_bytes());
                e.memory.write(pc, &code).unwrap();
                let end = pc + code.len() as u64;
                let target = end.wrapping_add_signed(i64::from(disp));
                let expected = if addr32 {
                    u64::from(target as u32)
                } else {
                    target
                };
                for _ in 0..2 {
                    // the same guest PC cold, then cached
                    e.reg_write(Register::RAX, u64::MAX);
                    e.emu_start(pc, end, 0, 1).unwrap();
                    assert_eq!(
                        e.reg_read(Register::RAX),
                        expected,
                        "{pc:#x}/{disp}/{addr32}"
                    );
                    assert_eq!(e.reg_read(Register::RIP), end);
                }
            }
        }
    }
}

#[test]
fn ip_relative_data_adds_fs_after_wrapping_but_lea_does_not() {
    const PC: u64 = 0x1_ffff_fff0;
    const FS: u64 = 0x3_0000_0000;
    const OFFSET: u64 = 0x18;
    let mut e = Engine::new(EngineMode::Mode64);
    e.memory.map(PC & !0xfff, 4096, Permission::ALL).unwrap();
    for page in [0, FS] {
        e.memory
            .map(page, 4096, Permission::READ | Permission::WRITE)
            .unwrap();
    }
    e.memory.write_u32(OFFSET, DECOY).unwrap();
    e.memory.write_u32(FS + OFFSET, WANTED).unwrap();
    e.set_fs_base(FS);
    // All three instructions end at PC+8. +0x20 therefore wraps to 0x18.
    for (opcode, expect_ax, expect_mem) in [
        (0x8d, OFFSET as u32, WANTED),
        (0x8b, WANTED, WANTED),
        (0x89, 0xcafe_1234, 0xcafe_1234),
    ] {
        e.memory
            .write(PC, &[0x64, 0x67, opcode, 0x05, 0x20, 0, 0, 0])
            .unwrap();
        e.reg_write(Register::EAX, 0xcafe_1234);
        e.emu_start(PC, PC + 8, 0, 1).unwrap();
        assert_eq!(e.reg_read(Register::EAX), u64::from(expect_ax));
        assert_eq!(e.memory.read_u32(FS + OFFSET).unwrap(), expect_mem);
        assert_eq!(e.memory.read_u32(OFFSET).unwrap(), DECOY);
    }
}

#[cfg(target_arch = "x86_64")]
#[test]
fn ip_relative_native_lea_matches_guest_at_the_same_pc() {
    let next: u64;
    let value: u64;
    // SAFETY: two fixed LEAs, no memory operands are dereferenced. The label
    // gives the actual end address independently of the instruction tested.
    unsafe {
        std::arch::asm!("lea {next}, [rip + 2f]", ".byte 0x67,0x48,0x8d,0x05,0xf0,0xff,0xff,0xff", "2:",
            next=out(reg) next,out("rax") value,options(nostack,nomem,preserves_flags));
    }
    let pc = next - 8;
    assert_eq!(value, u64::from((next as u32).wrapping_sub(16)));
    let mut e = Engine::new(EngineMode::Mode64);
    e.memory.map(pc & !0xfff, 8192, Permission::ALL).unwrap();
    e.memory
        .write(pc, &[0x67, 0x48, 0x8d, 0x05, 0xf0, 0xff, 0xff, 0xff])
        .unwrap();
    e.emu_start(pc, next, 0, 1).unwrap();
    assert_eq!(e.reg_read(Register::RAX), value);
}

#[cfg(target_arch = "x86")]
#[test]
fn ip_relative_encoding_in_mode32_is_di_not_a_program_counter() {
    for edi in [0u32, 0xfffe, 0x1357_0001, u32::MAX] {
        let eax: u32;
        // SAFETY: a fixed 32-bit-process LEA. Address size 16 selects DI;
        // there is no displacement and no memory is touched.
        unsafe {
            std::arch::asm!(".byte 0x67,0x8d,0x05",in("edi") edi,out("eax") eax,options(nostack,nomem,preserves_flags));
        }
        let mut e = engine_for(EngineMode::Mode32);
        e.reg_write(Register::EDI, u64::from(edi));
        run(&mut e, &[0x67, 0x8d, 0x05], 1);
        assert_eq!(eax, edi & 0xffff);
        assert_eq!(e.reg_read(Register::EAX), u64::from(eax));
        assert_eq!(e.reg_read(Register::RIP), CODE + 3);
    }
}

#[test]
fn ip_relative_readonly_store_reports_the_translated_address_and_writes_nothing() {
    use remu64::{AccessKind, EmulatorError};
    let mut e = Engine::new(EngineMode::Mode64);
    let pc = 0x1_0000_1000;
    e.memory.map(pc, 4096, Permission::ALL).unwrap();
    e.memory.map(0x2000, 4096, Permission::READ).unwrap();
    // Next EIP 0x1007 + 0x0ff9 = 0x2000, a mapped but read-only page.
    e.memory
        .write(pc, &[0x67, 0x89, 0x05, 0xf9, 0x0f, 0, 0])
        .unwrap();
    e.reg_write(Register::RAX, 0x1234_5678_89ab_cdef);
    let err = e.emu_start(pc, pc + 7, 0, 1).unwrap_err();
    assert!(
        matches!(
            err,
            EmulatorError::PermissionDenied {
                address: 0x2000,
                kind: AccessKind::Write,
                ..
            }
        ),
        "{err:?}"
    );
    // Unlike REP, scalar execute-time faults keep the pre-advanced RIP (handoff H2-R).
    assert_eq!(e.reg_read(Register::RIP), pc + 7);
    assert_eq!(e.reg_read(Register::RAX), 0x1234_5678_89ab_cdef);
    assert_eq!(e.memory.read_u32(0x2000).unwrap(), 0);
}

/// Independent check of the twelve addr16 LEA forms in the Mode32 differential
/// roster. This is a normal Win32 process running fixed, compiled instructions;
/// register values are inputs, never executable bytes supplied at run time.
#[cfg(all(windows, target_arch = "x86"))]
#[test]
fn i686_native_lea_matches_all_twelve_addr16_roster_forms() {
    let mut e = engine_for(EngineMode::Mode32);
    let mut rows = 0;
    // Both sides get the same EAX upper half, which an AX result must retain.
    let mut regs = [0u32; 5]; // EBX, EBP, ESI, EDI, EAX
    fn verify(
        e: &mut Engine<remu64::OwnedMemory>,
        regs: [u32; 5],
        code: &[u8],
        native: u32,
        low: u32,
        word: bool,
    ) {
        let high = if word { regs[4] & 0xffff_0000 } else { 0 };
        assert_eq!(native, high | (low & 0xffff), "native {code:x?} {regs:x?}");
        let inputs = [
            Register::EBX,
            Register::EBP,
            Register::ESI,
            Register::EDI,
            Register::EAX,
        ];
        for (reg, val) in inputs.into_iter().zip(regs) {
            e.reg_write(reg, u64::from(val));
        }
        // Vary live flags and require LEA to preserve them.
        e.reg_write(Register::RFLAGS, u64::from(2 | (regs[4] & 0x8d5)));
        let flags = e.flags_read().bits();
        run(e, code, 1);
        assert_eq!(
            e.reg_read(Register::EAX),
            u64::from(native),
            "{code:x?} {regs:x?}"
        );
        assert_eq!(e.reg_read(Register::RIP), CODE + code.len() as u64);
        assert_eq!(e.flags_read().bits(), flags);
        for (&reg, val) in inputs[..4].iter().zip(regs) {
            assert_eq!(e.reg_read(reg), u64::from(val));
        }
    }
    macro_rules! row {
        ($offset:expr, $word:expr; $($byte:literal),+) => {{
            let result: u32;
            // SAFETY: ECX points to five initialized u32s. Save/restore the
            // nonvolatile registers we borrow. Only the listed literal LEA
            // executes between setup and restore; it does not read memory.
            unsafe {
                std::arch::asm!(
                    "push ebx", "push ebp", "push esi", "push edi",
                    "mov ebx,[ecx]", "mov ebp,[ecx+4]", "mov esi,[ecx+8]",
                    "mov edi,[ecx+12]", "mov eax,[ecx+16]",
                    concat!(".byte ", stringify!($($byte),+)),
                    "pop edi", "pop esi", "pop ebp", "pop ebx",
                    in("ecx") regs.as_ptr(), out("eax") result, options(preserves_flags)
                );
            }
            verify(&mut e, regs, &[$($byte),+], result, $offset, $word);
            rows += 1;
        }};
    }
    let mut rng = 0xe84d_9153u32;
    for i in 0..256 {
        for (j, r) in regs.iter_mut().enumerate() {
            rng ^= rng << 13;
            rng ^= rng >> 17;
            rng ^= rng << 5;
            *r = match i {
                0 => 0,
                1 => u32::MAX,
                2 => 0x8000,
                3 => 0xfffe + (j as u32),
                _ => rng,
            };
        }
        let [bx, bp, si, di, _] = regs;
        row!(bx.wrapping_add(si), false; 0x67, 0x8d, 0x00);
        row!(bx.wrapping_add(di), false; 0x67, 0x8d, 0x01);
        row!(bp.wrapping_add(si), false; 0x67, 0x8d, 0x02);
        row!(bp.wrapping_add(di), false; 0x67, 0x8d, 0x03);
        row!(si.wrapping_add(0x8000), false; 0x67, 0x8d, 0x84, 0x00, 0x80);
        row!(di.wrapping_add(0x8000), false; 0x67, 0x8d, 0x85, 0x00, 0x80);
        row!(bp.wrapping_add(0x8000), false; 0x67, 0x8d, 0x86, 0x00, 0x80);
        row!(bx.wrapping_add(0x8000), false; 0x67, 0x8d, 0x87, 0x00, 0x80);
        row!(bx.wrapping_add(si).wrapping_sub(1), false; 0x67, 0x8d, 0x40, 0xff);
        row!(bx.wrapping_add(si), true; 0x66, 0x67, 0x8d, 0x00);
        row!(di.wrapping_add(0x8000), true; 0x66, 0x67, 0x8d, 0x85, 0x00, 0x80);
        row!(0xf234u32, false; 0x67, 0x8d, 0x06, 0x34, 0xf2);
    }
    assert_eq!(rows, 12 * 256);
}

// A backward LOOP in Mode32 revisits its body; the forward-branch differential
// fixtures instead identify which arm was reached on a single pass.
#[derive(Clone, Copy, Debug)]
enum CounterBranch {
    Always,
    Equal,
    NotEqual,
}

type CounterEffect = (u32, u32, u32); // body visits (EAX), ECX, arithmetic flags
const CMP_FLAGS: u32 = 0x8d5;

fn backward_cases(mut visit: impl FnMut(CounterBranch, bool, u32, u32)) {
    let mut rows = 0;
    for op in [
        CounterBranch::Always,
        CounterBranch::Equal,
        CounterBranch::NotEqual,
    ] {
        for short in [false, true] {
            for (count, stop) in [
                (1, 1),
                (2, 1),
                (3, 3),
                (3, 0),
                (0x10001, 1),
                (0x10002, 3),
                (0x10000, 0x80000000),
                (1, 0x80000000),
                (2, 0x80000000),
                (0, 1),
            ] {
                // LOOP with full ECX initially zero would take 2^32 visits.
                // The two conditional forms at zero exit on visit 1 or 2.
                if count == 0 && !short && matches!(op, CounterBranch::Always) {
                    continue;
                }
                visit(op, short, count, stop);
                rows += 1;
            }
        }
    }
    assert_eq!(rows, 59);
}

fn backward_model(op: CounterBranch, short: bool, count: u32, stop: u32) -> CounterEffect {
    // Closed-form trip count, not a second interpreter of the branch.
    let mask = if short { u16::MAX as u32 } else { u32::MAX };
    let initial = count & mask;
    let period = if initial == 0 {
        u64::from(mask) + 1
    } else {
        u64::from(initial)
    };
    let visits = period.min(match op {
        CounterBranch::Always => period,
        CounterBranch::Equal => {
            if stop == 1 {
                2
            } else {
                1
            }
        }
        CounterBranch::NotEqual if stop != 0 => u64::from(stop),
        CounterBranch::NotEqual => period,
    });
    let visits = u32::try_from(visits).unwrap();
    let remaining = (count & !mask) | (count.wrapping_sub(visits) & mask);
    let sub = visits.wrapping_sub(stop);
    let flags = u32::from(visits < stop)
        | (u32::from((sub as u8).count_ones().is_multiple_of(2)) << 2)
        | ((visits ^ stop ^ sub) & 0x10)
        | (u32::from(sub == 0) << 6)
        | ((sub >> 31) << 7)
        | ((((visits ^ stop) & (visits ^ sub)) >> 31) << 11);
    (visits, remaining, flags)
}

// Optional receipt from the actual observation, never used as the expected value.
fn check_backward_effect(
    source: &str,
    op: CounterBranch,
    short: bool,
    count: u32,
    stop: u32,
    actual: CounterEffect,
) {
    if std::env::var_os("REMU64_PRINT_COUNTER32_ROWS").as_deref() == Some(std::ffi::OsStr::new("1"))
    {
        let (visits, remaining, flags) = actual;
        println!(
            "COUNTER32 {source} {op:?} {} {count} {stop} {visits} {remaining} {flags}",
            u8::from(short)
        );
    }
    assert_eq!(
        actual,
        backward_model(op, short, count, stop),
        "{source}: {op:?} short={short} count={count:#x} stop={stop:#x}"
    );
}

#[test]
fn backward_counter_mode32_matches_closed_form() {
    use remu64::{RunStop, hooks::NoHooks};
    backward_cases(|op, short, count, stop| {
        let opcode = match op {
            CounterBranch::Always => 0xe2,
            CounterBranch::Equal => 0xe1,
            CounterBranch::NotEqual => 0xe0,
        };
        // LEA EAX,[EAX+1]; CMP EAX,EDX; [67] LOOPcc back to LEA.
        let mut code = vec![0x8d, 0x40, 0x01, 0x39, 0xd0];
        if short {
            code.push(0x67);
        }
        code.extend([opcode, if short { 0xf8 } else { 0xf9 }]);
        let mut engine: Engine<remu64::OwnedMemory> = Engine::new(EngineMode::Mode32);
        engine
            .memory
            .map(CODE, 4096, Permission::READ | Permission::EXEC)
            .unwrap();
        engine.memory.write_code(CODE, &code).unwrap();
        let end = CODE + code.len() as u64;
        engine.memory.write_code(end, &[0x9c, 0x5a]).unwrap(); // PUSHFD; POP EDX
        engine
            .memory
            .map(CODE + 4096, 4096, Permission::READ | Permission::WRITE)
            .unwrap();
        engine.reg_write(Register::EAX, 0);
        engine.reg_write(Register::ECX, u64::from(count));
        engine.reg_write(Register::EDX, u64::from(stop));
        let reason = engine
            .emu_start_with_reason(CODE, end, 0, 3 * 65_538 + 1, &mut NoHooks)
            .unwrap();
        assert_eq!(
            reason,
            RunStop::Until,
            "{op:?} short={short} count={count:#x} stop={stop:#x}"
        );
        assert_eq!(engine.reg_read(Register::RIP), end);
        assert_eq!(engine.reg_read(Register::EDX), u64::from(stop));
        check_backward_effect(
            "remu",
            op,
            short,
            count,
            stop,
            (
                engine.reg_read(Register::EAX) as u32,
                engine.reg_read(Register::ECX) as u32,
                engine.reg_read(Register::RFLAGS) as u32 & CMP_FLAGS,
            ),
        );
        // Repeat from the same inputs, with no stop before the two instructions
        // that capture the flags. A host register read is not a guest PUSHFD.
        engine.reg_write(Register::EAX, 0);
        engine.reg_write(Register::ECX, u64::from(count));
        engine.reg_write(Register::EDX, u64::from(stop));
        engine.reg_write(Register::ESP, CODE + 8192);
        engine.reg_write(Register::RFLAGS, 2);
        let reason = engine
            .emu_start_with_reason(CODE, end + 2, 0, 3 * 65_538 + 3, &mut NoHooks)
            .unwrap();
        assert_eq!(reason, RunStop::Until);
        assert_eq!(engine.reg_read(Register::RIP), end + 2);
        assert_eq!(engine.reg_read(Register::ESP), CODE + 8192);
        check_backward_effect(
            "remu_snapshot",
            op,
            short,
            count,
            stop,
            (
                engine.reg_read(Register::EAX) as u32,
                engine.reg_read(Register::ECX) as u32,
                engine.reg_read(Register::EDX) as u32 & CMP_FLAGS,
            ),
        );
    });
}

#[cfg(all(windows, target_arch = "x86"))]
#[test]
fn backward_counter_native_i686_matches_closed_form() {
    backward_cases(|op, short, count, stop| {
        let (visits, remaining, flags): (u32, u32, u32);
        macro_rules! evaluate {
            ($prefix:literal,$branch:literal) => {
                // SAFETY: six compile-time register-only loops in the program's
                // text. Inputs are the finite roster above. PUSHFD/POP restores
                // ESP, no external address is touched, all outputs are declared.
                unsafe { core::arch::asm!("2:", "lea eax, [eax+1]", "cmp eax, edx", $prefix,
                    $branch, "pushfd", "pop edx", inout("eax") 0_u32 => visits,
                    inout("ecx") count => remaining, inout("edx") stop => flags); }
            };
        }
        match (op, short) {
            (CounterBranch::Always, false) => evaluate!("", "loop 2b"),
            (CounterBranch::Always, true) => evaluate!(".byte 0x67", "loop 2b"),
            (CounterBranch::Equal, false) => evaluate!("", "loope 2b"),
            (CounterBranch::Equal, true) => evaluate!(".byte 0x67", "loope 2b"),
            (CounterBranch::NotEqual, false) => evaluate!("", "loopne 2b"),
            (CounterBranch::NotEqual, true) => evaluate!(".byte 0x67", "loopne 2b"),
        }
        check_backward_effect(
            "native",
            op,
            short,
            count,
            stop,
            (visits, remaining, flags & CMP_FLAGS),
        );
    });
}
