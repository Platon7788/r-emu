//! CRC-32C operand semantics and sliced execution, via the public engine API.
//! A bitwise Castagnoli reference needs no host SIMD. On x86 and x86-64,
//! SSE4.2 provides a second, hardware result. For an eight-byte operand,
//! x86 uses two ordered dword updates; x86-64 uses one qword update.
//! REMU64_REQUIRE_SSE42=1 makes the hardware comparison mandatory.

use remu64::{
    Budget, Engine, EngineMode, Permission, Register, RunStop, hooks::NoHooks,
    memory::MemoryTrait as _,
};

// Unfinalized CRC: consume one little-endian operand or an entire prefix.
fn fold(mut crc: u32, bytes: &[u8]) -> u32 {
    for &byte in bytes {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0x82f6_3b78 & 0u32.wrapping_sub(crc & 1));
        }
    }
    crc
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
fn native_crc(crc: u32, bytes: &[u8]) -> Option<u32> {
    #[cfg(target_arch = "x86")]
    use std::arch::x86 as arch;
    #[cfg(target_arch = "x86_64")]
    use std::arch::x86_64 as arch;

    if !std::is_x86_feature_detected!("sse4.2") {
        return None;
    }
    // SAFETY: each intrinsic below requires SSE4.2, checked above.
    Some(unsafe {
        match bytes.len() {
            1 => arch::_mm_crc32_u8(crc, bytes[0]),
            2 => arch::_mm_crc32_u16(crc, u16::from_le_bytes(bytes.try_into().unwrap())),
            4 => arch::_mm_crc32_u32(crc, u32::from_le_bytes(bytes.try_into().unwrap())),
            #[cfg(target_arch = "x86_64")]
            8 => arch::_mm_crc32_u64(
                u64::from(crc),
                u64::from_le_bytes(bytes.try_into().unwrap()),
            ) as u32,
            #[cfg(target_arch = "x86")]
            8 => {
                // A 32-bit host has no qword intrinsic. CRC32C carries the
                // accumulator from the low-address dword into the next one.
                let lo = u32::from_le_bytes(bytes[..4].try_into().unwrap());
                let hi = u32::from_le_bytes(bytes[4..].try_into().unwrap());
                arch::_mm_crc32_u32(arch::_mm_crc32_u32(crc, lo), hi)
            }
            _ => unreachable!("CRC32 source widths are 1, 2, 4 or 8 bytes"),
        }
    })
}

#[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
fn native_crc(_: u32, _: &[u8]) -> Option<u32> {
    None
}

fn check_oracle(reference: u32, hardware: Option<u32>, required: bool) -> u32 {
    match hardware {
        Some(observed) => assert_eq!(
            reference, observed,
            "CRC32C reference disagrees with hardware"
        ),
        None => assert!(
            !required,
            "REMU64_REQUIRE_SSE42=1: no native SSE4.2 CRC32C oracle"
        ),
    }
    reference
}

fn expected_crc(crc: u32, bytes: &[u8]) -> u32 {
    check_oracle(
        fold(crc, bytes),
        native_crc(crc, bytes),
        std::env::var("REMU64_REQUIRE_SSE42").as_deref() == Ok("1"),
    )
}

#[test]
fn portable_oracle_still_checks_without_hardware() {
    assert_eq!(check_oracle(0x1234, None, false), 0x1234);
}

#[test]
#[should_panic(expected = "REMU64_REQUIRE_SSE42=1")]
fn strict_oracle_refuses_missing_hardware() {
    check_oracle(0, None, true);
}

#[test]
#[should_panic(expected = "reference disagrees with hardware")]
fn hardware_disagreement_is_not_ignored_in_nonstrict_mode() {
    check_oracle(0, Some(1), false);
}

const CODE: u64 = 0x1000;
const DATA: u64 = 0x6000;

fn engine() -> Engine<remu64::OwnedMemory> {
    let mut engine = Engine::new(EngineMode::Mode64);
    engine.memory.map(CODE, 0x1000, Permission::ALL).unwrap();
    engine
        .memory
        .map(DATA, 0x1000, Permission::READ | Permission::WRITE)
        .unwrap();
    engine
}

fn run(engine: &mut Engine<remu64::OwnedMemory>, code: &[u8]) {
    engine.memory.write(CODE, code).unwrap();
    engine.emu_start(CODE, 0, 0, 1).unwrap();
}

// A handful of accumulator/source draws, not just zero and all-ones: CRC-32C
// is a linear-feedback computation, so an off-by-one-bit polynomial mistake
// or a byte-order swap only shows up once the inputs have more than one bit
// set.
const ACCUMULATORS: [u32; 4] = [0x0000_0000, 0xFFFF_FFFF, 0x1234_5678, 0xEDB8_8320];

// --------------------------------------------------------------- r32, r/m8

/// `F2 0F 38 F0 C1` -> `crc32 eax, cl`.
const CRC32_EAX_CL: [u8; 5] = [0xF2, 0x0F, 0x38, 0xF0, 0xC1];

#[test]
fn crc32_r32_r8_matches_the_host() {
    for &crc in &ACCUMULATORS {
        for byte in [0x00u8, 0xFF, 0xAB, 0x7E] {
            let mut e = engine();
            e.reg_write(Register::EAX, crc as u64);
            e.reg_write(Register::ECX, byte as u64);
            run(&mut e, &CRC32_EAX_CL);

            let expected = expected_crc(crc, &byte.to_le_bytes());
            assert_eq!(
                e.reg_read(Register::RAX),
                expected as u64,
                "crc32 eax,cl: crc={crc:#x} byte={byte:#x}"
            );
        }
    }
}

// -------------------------------------------------------------- r32, r/m16

/// `F2 66 0F 38 F1 C1` -> `crc32 eax, cx`.
const CRC32_EAX_CX: [u8; 6] = [0xF2, 0x66, 0x0F, 0x38, 0xF1, 0xC1];

#[test]
fn crc32_r32_r16_matches_the_host_and_feeds_the_low_byte_first() {
    for &crc in &ACCUMULATORS {
        // Deliberately asymmetric bytes (0x12 vs 0x9A): if the implementation
        // fed the high byte first, this and the low-byte-first result would
        // differ, so a byte-order bug can't hide behind a palindromic input.
        for word in [0x0000u16, 0xFFFFu16, 0x9A12u16] {
            let mut e = engine();
            e.reg_write(Register::EAX, crc as u64);
            e.reg_write(Register::ECX, word as u64);
            run(&mut e, &CRC32_EAX_CX);

            let expected = expected_crc(crc, &word.to_le_bytes());
            assert_eq!(
                e.reg_read(Register::RAX),
                expected as u64,
                "crc32 eax,cx: crc={crc:#x} word={word:#x}"
            );
        }
    }
}

// -------------------------------------------------------------- r32, r/m32

/// `F2 0F 38 F1 C1` -> `crc32 eax, ecx`.
const CRC32_EAX_ECX: [u8; 5] = [0xF2, 0x0F, 0x38, 0xF1, 0xC1];

#[test]
fn crc32_r32_r32_matches_the_host() {
    for &crc in &ACCUMULATORS {
        for src in [0x0000_0000u32, 0xFFFF_FFFF, 0xDEAD_BEEF, 0x0123_4567] {
            let mut e = engine();
            e.reg_write(Register::EAX, crc as u64);
            e.reg_write(Register::ECX, src as u64);
            run(&mut e, &CRC32_EAX_ECX);

            let expected = expected_crc(crc, &src.to_le_bytes());
            assert_eq!(
                e.reg_read(Register::RAX),
                expected as u64,
                "crc32 eax,ecx: crc={crc:#x} src={src:#x}"
            );
        }
    }
}

// --------------------------------------------------------------- r64, r/m8

/// `F2 48 0F 38 F0 C1` -> `crc32 rax, cl`.
const CRC32_RAX_CL: [u8; 6] = [0xF2, 0x48, 0x0F, 0x38, 0xF0, 0xC1];

#[test]
fn crc32_r64_r8_matches_the_host_low_32_bits_and_zeroes_the_high_32() {
    for &crc in &ACCUMULATORS {
        for byte in [0x00u8, 0xFF, 0xAB, 0x7E] {
            let mut e = engine();
            // A 64-bit accumulator whose top half is garbage: the running
            // CRC only ever lives in the low 32 bits, so the top half of the
            // *input* must be ignored, not just the output.
            e.reg_write(Register::RAX, 0xFEED_FACE_0000_0000 | crc as u64);
            e.reg_write(Register::RCX, byte as u64);
            run(&mut e, &CRC32_RAX_CL);

            // No dedicated r64,r/m8 intrinsic exists; the byte-level step is
            // identical regardless of destination width (the algorithm never
            // reads bits above 31 of the accumulator), so _mm_crc32_u8 is
            // still the exact host oracle for the low 32 result bits.
            let expected_low32 = expected_crc(crc, &byte.to_le_bytes());
            let result = e.reg_read(Register::RAX);
            assert_eq!(
                result, expected_low32 as u64,
                "crc32 rax,cl: crc={crc:#x} byte={byte:#x} \
                 (also checks bits 63:32 came back zero)"
            );
        }
    }
}

// -------------------------------------------------------------- r64, r/m64

/// `F2 48 0F 38 F1 C1` -> `crc32 rax, rcx`.
const CRC32_RAX_RCX: [u8; 6] = [0xF2, 0x48, 0x0F, 0x38, 0xF1, 0xC1];

#[test]
fn crc32_r64_r64_matches_the_host_and_feeds_bytes_low_to_high() {
    for &crc in &ACCUMULATORS {
        for src in [
            0x0000_0000_0000_0000u64,
            0xFFFF_FFFF_FFFF_FFFF,
            0x0123_4567_89AB_CDEF,
            // Distinct, non-palindromic bytes in every position, so
            // processing them high-to-low instead of low-to-high would
            // change the result.
            0x0102_0304_0506_0708,
        ] {
            let mut e = engine();
            e.reg_write(Register::RAX, 0xFEED_FACE_0000_0000 | crc as u64);
            e.reg_write(Register::RCX, src);
            run(&mut e, &CRC32_RAX_RCX);

            let expected = u64::from(expected_crc(crc, &src.to_le_bytes()));
            assert_eq!(
                e.reg_read(Register::RAX),
                expected,
                "crc32 rax,rcx: crc={crc:#x} src={src:#x} \
                 (also checks bits 63:32 came back zero)"
            );
        }
    }
}

// ------------------------------------------------------------ memory forms

#[test]
fn crc32_r32_dword_memory_operand_matches_the_host() {
    // F2 0F 38 F1 03 -> crc32 eax, dword ptr [rbx]
    const CODE_BYTES: [u8; 5] = [0xF2, 0x0F, 0x38, 0xF1, 0x03];
    let crc = 0x1234_5678u32;
    let src = 0xCAFE_BABEu32;

    let mut e = engine();
    e.memory.write_u32(DATA, src).unwrap();
    e.reg_write(Register::EAX, crc as u64);
    e.reg_write(Register::RBX, DATA);
    run(&mut e, &CODE_BYTES);

    let expected = expected_crc(crc, &src.to_le_bytes());
    assert_eq!(e.reg_read(Register::RAX), expected as u64);
    // The instruction must not have touched its source.
    assert_eq!(e.memory.read_u32(DATA).unwrap(), src);
}

#[test]
fn crc32_r64_qword_memory_operand_matches_the_host() {
    // F2 48 0F 38 F1 03 -> crc32 rax, qword ptr [rbx]
    const CODE_BYTES: [u8; 6] = [0xF2, 0x48, 0x0F, 0x38, 0xF1, 0x03];
    let crc = 0xEDB8_8320u32;
    let src = 0x0102_0304_0506_0708u64;

    let mut e = engine();
    e.memory.write_u64(DATA, src).unwrap();
    e.reg_write(Register::RAX, 0xFEED_FACE_0000_0000 | crc as u64);
    e.reg_write(Register::RBX, DATA);
    run(&mut e, &CODE_BYTES);

    let expected = u64::from(expected_crc(crc, &src.to_le_bytes()));
    assert_eq!(e.reg_read(Register::RAX), expected);
    assert_eq!(e.memory.read_u64(DATA).unwrap(), src);
}

#[test]
fn crc32_r32_byte_memory_operand_matches_the_host() {
    // F2 0F 38 F0 03 -> crc32 eax, byte ptr [rbx]
    const CODE_BYTES: [u8; 5] = [0xF2, 0x0F, 0x38, 0xF0, 0x03];
    let crc = 0x9A12_5CE1u32;
    let src = 0x7Eu8;

    let mut e = engine();
    e.memory.write_u8(DATA, src).unwrap();
    e.reg_write(Register::EAX, crc as u64);
    e.reg_write(Register::RBX, DATA);
    run(&mut e, &CODE_BYTES);

    let expected = expected_crc(crc, &src.to_le_bytes());
    assert_eq!(e.reg_read(Register::RAX), expected as u64);
}

fn check_slices(mode: EngineMode, bytes: &[u8], grouped: bool, slice: usize) -> remu64::Result<()> {
    const BASE: u64 = 0x1000;
    const INPUT: u64 = 0x3003;
    let mut e = Engine::new(mode);
    let mut code = Vec::new();
    let mut ends = Vec::new();
    let mut used = 0;
    while used < bytes.len() {
        let dword = grouped && bytes.len() - used >= 4;
        // crc32 eax, byte/dword ptr [esi/rsi + disp8]
        code.extend_from_slice(&[
            0xf2,
            0x0f,
            0x38,
            if dword { 0xf1 } else { 0xf0 },
            0x46,
            i8::try_from(used).expect("fixture offset fits disp8") as u8,
        ]);
        used += if dword { 4 } else { 1 };
        ends.push((code.len(), u64::from(fold(u32::MAX, &bytes[..used]))));
    }
    code.extend_from_slice(&[0xf7, 0xd0]); // not eax: finalize
    ends.push((code.len(), u64::from(!fold(u32::MAX, bytes))));
    let until = BASE + code.len() as u64;
    e.memory
        .map(BASE, 4096, Permission::READ | Permission::EXEC)?;
    e.memory.write_code(BASE, &code)?;
    e.memory
        .map(0x3000, 4096, Permission::READ | Permission::WRITE)?;
    if !bytes.is_empty() {
        e.memory.write(INPUT, bytes)?;
    }
    e.reg_write(Register::ESI, INPUT);
    e.reg_write(Register::EAX, u32::MAX as u64);
    e.set_budget(Budget {
        instructions: Some(64),
        ..Budget::default()
    })?;
    let mut ip = BASE;
    for (n, chunk) in ends.chunks(slice).enumerate() {
        let (off, eax) = *chunk.last().unwrap();
        // One unused instruction of allowance on final call avoids a stop-priority tie.
        let last = off == code.len();
        let reason =
            e.emu_start_with_reason(ip, until, 0, chunk.len() + usize::from(last), &mut NoHooks)?;
        assert_eq!(
            reason,
            if last {
                RunStop::Until
            } else {
                RunStop::InstructionLimit
            }
        );
        ip = e.reg_read(Register::RIP);
        assert_eq!((ip, e.reg_read(Register::EAX)), (BASE + off as u64, eax));
        assert_eq!(
            e.budget_spent()?.instructions,
            (n * slice + chunk.len()) as u64
        );
    }
    assert_eq!(e.reg_read(Register::ESI), INPUT);
    Ok(())
}

#[test]
fn crc32c_sliced_public_client_matches_every_prefix() -> remu64::Result<()> {
    assert_eq!(!fold(u32::MAX, b""), 0);
    assert_eq!(!fold(u32::MAX, b"123456789"), 0xe3069283);
    let patterned: Vec<u8> = (0..32).map(|n| (n * 101 + 37) as u8).collect();
    for mode in [EngineMode::Mode32, EngineMode::Mode64] {
        for bytes in [
            &b""[..],
            &b"123456789"[..],
            &patterned[..3],
            &patterned[..4],
            &patterned[..5],
            &patterned[..16],
            &patterned[..31],
        ] {
            for grouped in [false, true] {
                for slice in [1, 3, 64] {
                    check_slices(mode, bytes, grouped, slice)?;
                }
            }
        }
    }
    Ok(())
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[test]
fn sse42_host_checks_the_standard_crc32c_vector_in_two_updates() {
    if std::is_x86_feature_detected!("sse4.2") {
        // The ninth byte makes the second update depend on the first. Unlike a
        // portable fallback, this must exercise hardware when the host has it.
        let prefix = native_crc(u32::MAX, b"12345678").expect("SSE4.2 qword update");
        let crc = native_crc(prefix, b"9").expect("SSE4.2 byte update");
        assert_eq!(!crc, 0xe306_9283);
    }
}
