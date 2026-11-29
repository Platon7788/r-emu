//! Known-answer tests for the default guest SHA profile. The arithmetic values
//! were independently measured with native register intrinsics on a Ryzen 9
//! 9950X3D. The 16-byte memory requirement below describes the guest, *not*
//! that host. Keep the independent hardware comparison in `alignment_rule`.
//! This target needs neither native SHA support nor a native exception handler.

use iced_x86::code_asm::*;
use remu64::{
    EmulatorError, Engine, EngineMode, OwnedMemory, Permission, Register, memory::MemoryTrait as _,
};

const CODE: u64 = 0x1000;
const DATA: u64 = 0x4000;
const X: u128 = 0x0123456789abcdef_fedcba9876543210;
const Y: u128 = 0x1d2c3b4a59687786_0f1e2d3c4b5a6978;
const Z: u128 = 0xaf023dc5261bd90a_ef01ca9821312817; // implicit XMM0 for SHA256RNDS2
const HIGH: u128 = 0x1122334455667788_99aabbccddeeff00;

fn check(expected: u128, emit: impl Fn(&mut CodeAssembler, bool) -> Result<(), IcedError>) {
    for policy in [
        remu64::ShaMemoryAlignment::Require16,
        remu64::ShaMemoryAlignment::AllowUnaligned,
    ] {
        for offset in [None, Some(0), Some(4), Some(8), Some(16), Some(32)] {
            let default = Engine::<OwnedMemory>::new(EngineMode::Mode64);
            assert_eq!(
                default.sha_memory_alignment(),
                remu64::ShaMemoryAlignment::Require16
            );
            let mut e = default.with_sha_memory_alignment(policy);
            e.memory.map(CODE, 4096, Permission::ALL).unwrap();
            e.memory
                .map(DATA, 4096, Permission::READ | Permission::WRITE)
                .unwrap();
            let addr = DATA + offset.unwrap_or(0);
            e.reg_write(Register::RSI, addr);
            // Poison the source not named by this operand form.
            let (reg, mem) = if offset.is_some() { (!Y, Y) } else { (Y, !Y) };
            e.memory.write(addr, &mem.to_le_bytes()).unwrap();
            e.ymm_write(Register::YMM0, [Z, !HIGH]);
            e.ymm_write(Register::YMM1, [X, HIGH]);
            e.ymm_write(Register::YMM2, [reg, HIGH]);
            let mut a = CodeAssembler::new(64).unwrap();
            emit(&mut a, offset.is_some()).unwrap();
            let code = a.assemble(CODE).unwrap();
            e.memory.write(CODE, &code).unwrap();
            let outcome = e.emu_start(CODE, CODE + code.len() as u64, 0, 1);
            if policy == remu64::ShaMemoryAlignment::Require16 && matches!(offset, Some(4 | 8)) {
                assert!(
                    matches!(&outcome, Err(EmulatorError::FaultsInUserMode(s)) if s.contains("16-byte aligned")),
                    "offset {offset:?}: {outcome:?}"
                );
                assert_eq!(
                    e.ymm_read(Register::YMM1),
                    [X, HIGH],
                    "refused operand at {offset:?} changed destination"
                );
            } else {
                outcome.unwrap();
                assert_eq!(
                    e.ymm_read(Register::YMM1),
                    [expected, HIGH],
                    "operand {offset:?}"
                );
            }
            assert_eq!(e.ymm_read(Register::YMM0), [Z, !HIGH]);
            assert_eq!(e.ymm_read(Register::YMM2), [reg, HIGH]);
            let mut bytes = [0; 16];
            e.memory.read(addr, &mut bytes).unwrap();
            assert_eq!(bytes, mem.to_le_bytes());
        }
    }
}

#[test]
fn relaxed_sha_alignment_is_local_and_still_requires_readable_memory() {
    use remu64::ShaMemoryAlignment::{AllowUnaligned, Require16};
    let original = Engine::new_memory(
        EngineMode::Mode64,
        remu64::CowMemory::new(std::sync::Arc::new(OwnedMemory::<4096>::new())),
    );
    let mut e = original.clone().with_sha_memory_alignment(AllowUnaligned);
    assert_eq!(original.sha_memory_alignment(), Require16);
    assert_eq!(e.clone().sha_memory_alignment(), AllowUnaligned);
    e.memory.map(CODE, 4096, Permission::ALL).unwrap();
    e.memory.map(DATA, 4096, Permission::WRITE).unwrap();
    let mut a = CodeAssembler::new(64).unwrap();
    a.sha1msg1(xmm1, xmmword_ptr(rsi)).unwrap();
    let code = a.assemble(CODE).unwrap();
    e.memory.write(CODE, &code).unwrap();
    e.reg_write(Register::RSI, DATA + 1);
    e.ymm_write(Register::YMM1, [X, HIGH]);
    assert!(matches!(
        e.emu_start(CODE, CODE + code.len() as u64, 0, 1),
        Err(EmulatorError::PermissionDenied { .. })
    ));
    assert_eq!(e.ymm_read(Register::YMM1), [X, HIGH]);
}

// Each row is a separate libtest case so a failure names its instruction.
macro_rules! sha_case {
    ($op:ident, $expected:expr) => {
        #[test]
        fn $op() {
            check($expected, |a, memory| {
                if memory {
                    a.$op(xmm1, xmmword_ptr(rsi))
                } else {
                    a.$op(xmm1, xmm2)
                }
            });
        }
    };
}
sha_case!(sha1msg1, 0xffffffff_ffffffff_e3f081d2_2f3c4596);
sha_case!(sha1msg2, 0xb09665c2_0d6bc1a7_6b0da7c1_8d84afa5);
sha_case!(sha1nexte, 0xdd750ca3_59687786_0f1e2d3c_4b5a6978);
// The native register instruction supplies one answer per round function.
#[test]
fn sha1rnds4() {
    const EXPECTED: [u128; 4] = [
        0x6e863ca8_40fda896_61f06aa7_e6bd0716,
        0x4aa3fe73_de5e10b6_639bb204_ac64864c,
        0x18f289cd_bd4930d1_8cbbd371_b3e357e7,
        0x8ca65067_69e3111a_56c49934_c346bbd9,
    ];
    // Exercise all encoded high bits, not just the four canonical immediates.
    for imm in 0..=u8::MAX {
        check(EXPECTED[usize::from(imm & 3)], |a, memory| {
            if memory {
                a.sha1rnds4(xmm1, xmmword_ptr(rsi), u32::from(imm))
            } else {
                a.sha1rnds4(xmm1, xmm2, u32::from(imm))
            }
        });
    }
}
sha_case!(sha256msg1, 0x64c73092_a92bbc5d_3c3a86e4_76d443a1);
sha_case!(sha256msg2, 0x19795b7e_53bdec97_99a7c0d5_ab79ef94);
sha_case!(sha256rnds2, 0x5cf278b7_732a6262_de9cc2d5_f5b6e944);

/// One compression block: four groups seed the rolling schedule, then SHA1MSG1,
/// XOR and SHA1MSG2 expand it. XMM0 holds A..D and XMM1 carries the E term.
fn sha1_compression_block() -> Vec<u8> {
    let mut a = CodeAssembler::new(64).unwrap();
    let queue = [xmm4, xmm5, xmm6, xmm7];
    for group in 0..20 {
        let q = queue[group % 4];
        if group >= 4 {
            a.sha1msg1(q, queue[(group + 1) % 4]).unwrap();
            a.pxor(q, queue[(group + 2) % 4]).unwrap();
            a.sha1msg2(q, queue[(group + 3) % 4]).unwrap();
        }
        if group == 0 {
            a.paddd(xmm1, q).unwrap();
        } else {
            a.sha1nexte(xmm1, q).unwrap();
        }
        a.movdqa(xmm2, xmm0).unwrap();
        a.sha1rnds4(xmm0, xmm1, (group / 5) as u32).unwrap();
        a.movdqa(xmm1, xmm2).unwrap();
    }
    a.paddd(xmm0, xmm8).unwrap();
    a.sha1nexte(xmm1, xmm9).unwrap();
    a.assemble(CODE).unwrap()
}

#[test]
fn sha1_complete_messages_match_across_budgeted_resumes() {
    use iced_x86::{Decoder, DecoderOptions};
    use remu64::{RunStop, hooks::NoHooks};

    let code = sha1_compression_block();
    let end = CODE + code.len() as u64;
    let ends: Vec<_> = Decoder::with_ip(64, &code, CODE, DecoderOptions::NONE)
        .into_iter()
        .map(|inst| inst.next_ip())
        .collect();
    assert_eq!(ends.len(), 130);
    let mut em = Engine::<OwnedMemory>::new(EngineMode::Mode64);
    em.memory
        .map(CODE, 4096, Permission::READ | Permission::EXEC)
        .unwrap();
    em.memory.write_code(CODE, &code).unwrap();
    // Frozen digests from hashlib over the unpadded inputs. Padding and loading
    // the block are host-side; the guest expands the schedule and computes the digest state.
    for (label, data, expected) in [
        (
            "empty",
            Vec::<u8>::new(),
            "da39a3ee5e6b4b0d3255bfef95601890afd80709",
        ),
        (
            "abc",
            b"abc".to_vec(),
            "a9993e364706816aba3e25717850c26c9cd0d89d",
        ),
        (
            "len55",
            (0..55u8).collect(),
            "8ae2d46729cfe68ff927af5eec9c7d1b66d65ac2",
        ),
        (
            "len56",
            (0..56u8).collect(),
            "636e2ec698dac903498e648bd2f3af641d3c88cb",
        ),
        (
            "len64",
            (0..64u8).collect(),
            "c6138d514ffa2135bfce0ed0b8fac65669917ec7",
        ),
        (
            "len255",
            (0..255u8).collect(),
            "fa2c27c443e60a0bcd8a1eb82d20fec20759c03e",
        ),
    ] {
        for budget in [256, 17] {
            let mut abcd = 0x67452301_efcdab89_98badcfe_10325476u128;
            let mut e = 0xc3d2e1f0u128 << 96;
            let n = (data.len() as u64) * 8;
            let mut data = data.to_vec();
            data.push(0x80);
            while data.len() % 64 != 56 {
                data.push(0);
            }
            data.extend_from_slice(&n.to_be_bytes());
            for block in data.as_chunks::<64>().0 {
                for (reg, part) in [
                    Register::XMM4,
                    Register::XMM5,
                    Register::XMM6,
                    Register::XMM7,
                ]
                .into_iter()
                .zip(block.as_chunks::<16>().0)
                {
                    em.xmm_write(reg, u128::from_be_bytes(*part));
                }
                for (reg, value) in [
                    (Register::XMM0, abcd),
                    (Register::XMM8, abcd),
                    (Register::XMM1, e),
                    (Register::XMM9, e),
                ] {
                    em.xmm_write(reg, value);
                }
                // Resume at the observed RIP, retaining the engine and its register state.
                let mut ip = CODE;
                for chunk in ends.chunks(budget) {
                    let stop = em
                        .emu_start_with_reason(ip, end, 0, budget, &mut NoHooks)
                        .unwrap();
                    ip = em.reg_read(Register::RIP);
                    assert_eq!(
                        ip,
                        *chunk.last().unwrap(),
                        "wrong resume RIP: {label}, budget {budget}"
                    );
                    let expected_stop = if ip == end {
                        RunStop::Until
                    } else {
                        RunStop::InstructionLimit
                    };
                    assert_eq!(stop, expected_stop, "{label}, budget {budget}");
                }
                abcd = em.xmm_read(Register::XMM0);
                e = em.xmm_read(Register::XMM1) & (u128::MAX << 96);
            }
            assert_eq!(
                format!("{abcd:032x}{:08x}", e >> 96),
                expected,
                "{label}, budget {budget}"
            );
        }
    }
}
