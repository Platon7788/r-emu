use remu64::{Engine, EngineMode, Permission, Register, memory::MemoryTrait};

fn setup_engine() -> Engine<impl MemoryTrait> {
    let mut engine = Engine::new(EngineMode::Mode64);
    engine.memory.map(0x1000, 0x3000, Permission::ALL).unwrap();
    engine
}

#[test]
fn test_pdep_simple() {
    let mut engine = setup_engine();

    // Test basic PDEP operation
    // Source bits: 0b1101 (0xD)
    // Mask: 0b11110000 (0xF0)
    // Expected: bits from source placed at mask positions
    // Result: 0b11010000 (0xD0)

    let code = vec![
        0x48, 0xB8, 0x0D, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // mov rax, 0xD
        0x48, 0xBB, 0xF0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // mov rbx, 0xF0
        0xC4, 0xE2, 0xFB, 0xF5, 0xCB, // pdep rcx, rax, rbx
    ];
    engine.memory.write(0x1000, &code).unwrap();
    engine.cpu.write_reg(Register::RIP, 0x1000);

    engine
        .emu_start(0x1000, 0x1000 + code.len() as u64, 0, 0)
        .unwrap();

    assert_eq!(engine.cpu.read_reg(Register::RCX), 0xD0);
}

#[test]
fn test_pdep_scattered_bits() {
    let mut engine = setup_engine();

    // Test with scattered mask bits
    // Source: 0b111 (0x7)
    // Mask: 0b10101000 (0xA8)
    // Expected: source bits placed at positions 3, 5, 7
    // Result: 0b10101000 (0xA8)

    let code = vec![
        0x48, 0xB8, 0x07, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // mov rax, 0x7
        0x48, 0xBB, 0xA8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // mov rbx, 0xA8
        0xC4, 0xE2, 0xFB, 0xF5, 0xCB, // pdep rcx, rax, rbx
    ];
    engine.memory.write(0x1000, &code).unwrap();
    engine.cpu.write_reg(Register::RIP, 0x1000);

    engine
        .emu_start(0x1000, 0x1000 + code.len() as u64, 0, 0)
        .unwrap();

    assert_eq!(engine.cpu.read_reg(Register::RCX), 0xA8);
}

#[test]
fn test_pdep_partial_bits() {
    let mut engine = setup_engine();

    // Test with partial bits from source
    // Source: 0b1010 (0xA)
    // Mask: 0b11110000 (0xF0)
    // Expected: only alternating bits deposited
    // Result: 0b10100000 (0xA0)

    let code = vec![
        0x48, 0xB8, 0x0A, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // mov rax, 0xA
        0x48, 0xBB, 0xF0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // mov rbx, 0xF0
        0xC4, 0xE2, 0xFB, 0xF5, 0xCB, // pdep rcx, rax, rbx
    ];
    engine.memory.write(0x1000, &code).unwrap();
    engine.cpu.write_reg(Register::RIP, 0x1000);

    engine
        .emu_start(0x1000, 0x1000 + code.len() as u64, 0, 0)
        .unwrap();

    assert_eq!(engine.cpu.read_reg(Register::RCX), 0xA0);
}

#[test]
fn test_pdep_zero_mask() {
    let mut engine = setup_engine();

    // Test with zero mask - should always produce zero
    let code = vec![
        0x48, 0xB8, 0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, // mov rax, 0xFFFFFFFF
        0x48, 0xBB, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // mov rbx, 0x0
        0xC4, 0xE2, 0xFB, 0xF5, 0xCB, // pdep rcx, rax, rbx
    ];
    engine.memory.write(0x1000, &code).unwrap();
    engine.cpu.write_reg(Register::RIP, 0x1000);

    engine
        .emu_start(0x1000, 0x1000 + code.len() as u64, 0, 0)
        .unwrap();

    assert_eq!(engine.cpu.read_reg(Register::RCX), 0x0);
}

#[test]
fn test_pdep_full_mask() {
    let mut engine = setup_engine();

    // Test with full mask - should copy source bits as-is
    let code = vec![
        0x48, 0xB8, 0x78, 0x56, 0x34, 0x12, 0x00, 0x00, 0x00, 0x00, // mov rax, 0x12345678
        0x48, 0xBB, 0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, // mov rbx, 0xFFFFFFFF
        0xC4, 0xE2, 0xFB, 0xF5, 0xCB, // pdep rcx, rax, rbx
    ];
    engine.memory.write(0x1000, &code).unwrap();
    engine.cpu.write_reg(Register::RIP, 0x1000);

    engine
        .emu_start(0x1000, 0x1000 + code.len() as u64, 0, 0)
        .unwrap();

    assert_eq!(engine.cpu.read_reg(Register::RCX), 0x12345678);
}

#[test]
fn test_pdep_32bit() {
    let mut engine = setup_engine();

    // Test 32-bit PDEP operation
    let code = vec![
        0x48, 0xB8, 0x78, 0x56, 0x34, 0x12, 0xFF, 0xFF, 0xFF,
        0xFF, // mov rax, 0xFFFFFFFF12345678
        0x48, 0xBB, 0xF0, 0xF0, 0xF0, 0xF0, 0xFF, 0xFF, 0xFF,
        0xFF, // mov rbx, 0xFFFFFFFFF0F0F0F0
        0xC4, 0xE2, 0x7B, 0xF5, 0xCB, // pdep ecx, eax, ebx (32-bit)
    ];
    engine.memory.write(0x1000, &code).unwrap();
    engine.cpu.write_reg(Register::RIP, 0x1000);

    engine
        .emu_start(0x1000, 0x1000 + code.len() as u64, 0, 0)
        .unwrap();

    // Result should only use lower 32 bits
    assert_eq!(engine.cpu.read_reg(Register::RCX) & 0xFFFFFFFF, 0x50607080);
}

#[test]
fn test_pdep_memory_source() {
    let mut engine = setup_engine();

    // Test PDEP with memory source (mask)
    // Write mask to memory
    engine
        .memory
        .write(0x2000, &0xF0F0u64.to_le_bytes())
        .unwrap();

    let code = vec![
        0x48, 0xB8, 0xFF, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // mov rax, 0xFF
        0xC4, 0xE2, 0xFB, 0xF5, 0x0C, 0x25, // pdep rcx, rax, [0x2000]
        0x00, 0x20, 0x00, 0x00, // [0x2000] address
    ];
    engine.memory.write(0x1000, &code).unwrap();
    engine.cpu.write_reg(Register::RIP, 0x1000);

    engine
        .emu_start(0x1000, 0x1000 + code.len() as u64, 0, 0)
        .unwrap();

    assert_eq!(engine.cpu.read_reg(Register::RCX), 0xF0F0);
}

// Win64 functions from tests/fixtures/morton.c. Each array is the entire code
// section of the named function; none has relocations. The tests need neither
// a host C compiler nor native BMI2.
// MSVC: cl /nologo /c /O2 /Oi /Gy /W4 /WX morton.c
// clang-cl 22.1.3: same flags plus /clang:-mbmi2.
const MSVC_MORTON: [&[u8]; 6] = [
    // pack2
    &[
        0xb8, 0x55, 0x55, 0x55, 0x55, 0xc4, 0xe2, 0x73, 0xf5, 0xc0, 0xb9, 0xaa, 0xaa, 0xaa, 0xaa,
        0xc4, 0xe2, 0x6b, 0xf5, 0xc9, 0x0b, 0xc1, 0xc3,
    ],
    // unpack2
    &[
        0xb8, 0xaa, 0xaa, 0xaa, 0xaa, 0xba, 0x55, 0x55, 0x55, 0x55, 0xc4, 0xe2, 0x72, 0xf5, 0xc0,
        0xc1, 0xe0, 0x10, 0xc4, 0xe2, 0x72, 0xf5, 0xca, 0x0b, 0xc1, 0xc3,
    ],
    // pack3
    &[
        0x8b, 0xc1, 0x48, 0xb9, 0x49, 0x92, 0x24, 0x49, 0x92, 0x24, 0x49, 0x12, 0xc4, 0xe2, 0xfb,
        0xf5, 0xc1, 0x8b, 0xca, 0x48, 0xba, 0x92, 0x24, 0x49, 0x92, 0x24, 0x49, 0x92, 0x24, 0xc4,
        0xe2, 0xf3, 0xf5, 0xca, 0x48, 0x0b, 0xc1, 0x48, 0xba, 0x24, 0x49, 0x92, 0x24, 0x49, 0x92,
        0x24, 0x49, 0x41, 0x8b, 0xc8, 0xc4, 0xe2, 0xf3, 0xf5, 0xd2, 0x48, 0x0b, 0xc2, 0xc3,
    ],
    // unpack3x
    &[
        0x48, 0xb8, 0x49, 0x92, 0x24, 0x49, 0x92, 0x24, 0x49, 0x12, 0xc4, 0xe2, 0xf2, 0xf5, 0xc0,
        0xc3,
    ],
    // unpack3y
    &[
        0x48, 0xb8, 0x92, 0x24, 0x49, 0x92, 0x24, 0x49, 0x92, 0x24, 0xc4, 0xe2, 0xf2, 0xf5, 0xc0,
        0xc3,
    ],
    // unpack3z
    &[
        0x48, 0xb8, 0x24, 0x49, 0x92, 0x24, 0x49, 0x92, 0x24, 0x49, 0xc4, 0xe2, 0xf2, 0xf5, 0xc0,
        0xc3,
    ],
];

#[test]
fn msvc_morton_leaves_match_independent_bit_interleaving() {
    check_morton_leaves(&MSVC_MORTON);
}

#[test]
fn clang_cl_morton_leaves_match_independent_bit_interleaving() {
    // The two compilers agree byte-for-byte for the three 3D extraction
    // functions, but choose different code for the other three functions.
    let clang: [&[u8]; 6] = [
        // pack2
        &[
            0xb8, 0x55, 0x55, 0x55, 0x55, 0xc4, 0xe2, 0x73, 0xf5, 0xc8, 0xb8, 0xaa, 0xaa, 0xaa,
            0xaa, 0xc4, 0xe2, 0x6b, 0xf5, 0xc0, 0x09, 0xc8, 0xc3,
        ],
        // unpack2
        &[
            0xb8, 0x55, 0x55, 0x55, 0x55, 0xc4, 0xe2, 0x72, 0xf5, 0xd0, 0xb8, 0xaa, 0xaa, 0xaa,
            0xaa, 0xc4, 0xe2, 0x72, 0xf5, 0xc0, 0xc1, 0xe0, 0x10, 0x09, 0xd0, 0xc3,
        ],
        // pack3
        &[
            0x48, 0xb8, 0x49, 0x92, 0x24, 0x49, 0x92, 0x24, 0x49, 0x12, 0xc4, 0xe2, 0xf3, 0xf5,
            0xc0, 0x48, 0xb9, 0x92, 0x24, 0x49, 0x92, 0x24, 0x49, 0x92, 0x24, 0xc4, 0xe2, 0xeb,
            0xf5, 0xc9, 0x48, 0x09, 0xc1, 0x48, 0xb8, 0x24, 0x49, 0x92, 0x24, 0x49, 0x92, 0x24,
            0x49, 0xc4, 0xe2, 0xbb, 0xf5, 0xc0, 0x48, 0x09, 0xc8, 0xc3,
        ],
        MSVC_MORTON[3], // unpack3x: identical code
        MSVC_MORTON[4], // unpack3y: identical code
        MSVC_MORTON[5], // unpack3z: identical code
    ];
    check_morton_leaves(&clang);
}

fn pack(coords: &[u64], bits: u32) -> u64 {
    let mut word = 0;
    for i in 0..bits {
        for (axis, &coordinate) in coords.iter().enumerate() {
            word |= ((coordinate >> i) & 1) << (i as usize * coords.len() + axis);
        }
    }
    word
}
fn unpack(word: u64, dims: u32, axis: u32, bits: u32) -> u64 {
    (0..bits).fold(0, |out, i| out | (((word >> (dims * i + axis)) & 1) << i))
}

fn check_morton_leaves(leaves: &[&[u8]; 6]) {
    use remu64::{RunStop, hooks::NoHooks};

    let mut e = Engine::new(EngineMode::Mode64);
    const CODE: u64 = 0x1000;
    const RETURN: u64 = CODE + 0xf00;
    const SP: u64 = 0x3808;
    e.memory
        .map(CODE, 4096, Permission::READ | Permission::EXEC)
        .unwrap();
    e.memory
        .map(0x3000, 4096, Permission::READ | Permission::WRITE)
        .unwrap();
    for (i, leaf) in leaves.iter().enumerate() {
        e.memory.write_code(CODE + 256 * i as u64, leaf).unwrap();
    }
    // Include every decode bit, including the unused bit 63 of a 3D word.
    // Decode independently chosen words, not just the result of a successful encode.
    let basis = (0..64).map(|i| {
        (
            1_u64 << (i % 32),
            1_u64 << ((i + 9) % 32),
            1_u64 << ((i + 21) % 32),
            1_u64 << (i % 32),
            1_u64 << i,
        )
    });
    for (x, y, z, d2, d3) in basis.chain([
        (0, 0, 0, 0, 0),
        (
            u32::MAX as u64,
            u32::MAX as u64,
            u32::MAX as u64,
            u32::MAX as u64,
            u64::MAX,
        ),
        (
            0x123456,
            0x65abcd,
            0x1789ef,
            0x6dab4913,
            0x2b1f89ec_82a51f67,
        ),
    ]) {
        let wanted = [
            pack(&[x, y], 16),
            unpack(d2, 2, 0, 16) | (unpack(d2, 2, 1, 16) << 16),
            pack(&[x, y, z], 21),
            unpack(d3, 3, 0, 21),
            unpack(d3, 3, 1, 21),
            unpack(d3, 3, 2, 21),
        ];
        for (i, arg) in [x, d2, x, d3, d3, d3].into_iter().enumerate() {
            e.reg_write(Register::RCX, arg);
            e.reg_write(Register::RDX, y);
            e.reg_write(Register::R8, z);
            e.reg_write(Register::RSP, SP);
            e.memory.write_u64(SP, RETURN).unwrap();
            let stop = e
                .emu_start_with_reason(CODE + 256 * i as u64, RETURN, 0, 64, &mut NoHooks)
                .unwrap();
            assert_eq!(stop, RunStop::Until);
            assert_eq!(e.reg_read(Register::RSP), SP + 8);
            let got = e.reg_read(Register::RAX);
            assert_eq!(
                if i < 2 { got & u32::MAX as u64 } else { got },
                wanted[i],
                "leaf {i}, args {arg:x} {y:x} {z:x}"
            );
        }
    }
}

// The complete, relocation-free MSVC x86 /O2 /Oi /Gy sections from
// tests/fixtures/morton.c. Win32 cdecl takes both arguments on the stack;
// using a 32-bit *host* to run Win64 leaves does not test this ABI.
const MSVC_WIN32_MORTON: [&[u8]; 2] = [
    &[
        0x8b, 0x44, 0x24, 0x04, 0xb9, 0x55, 0x55, 0x55, 0x55, 0xc4, 0xe2, 0x7b, 0xf5, 0xc1, 0x8b,
        0x4c, 0x24, 0x08, 0xba, 0xaa, 0xaa, 0xaa, 0xaa, 0xc4, 0xe2, 0x73, 0xf5, 0xca, 0x0b, 0xc1,
        0xc3,
    ],
    &[
        0x8b, 0x4c, 0x24, 0x04, 0xb8, 0xaa, 0xaa, 0xaa, 0xaa, 0xc4, 0xe2, 0x72, 0xf5, 0xc0, 0xba,
        0x55, 0x55, 0x55, 0x55, 0xc1, 0xe0, 0x10, 0xc4, 0xe2, 0x72, 0xf5, 0xca, 0x0b, 0xc1, 0xc3,
    ],
];

#[test]
fn msvc_win32_morton_leaves_match_independent_bit_interleaving() {
    use remu64::{RunStop, hooks::NoHooks};
    const CODE: u64 = 0x1000;
    const DONE: u64 = CODE + 0xf00;
    const SP: u64 = 0x380c;
    let mut e = Engine::new(EngineMode::Mode32);
    e.memory
        .map(CODE, 4096, Permission::READ | Permission::EXEC)
        .unwrap();
    e.memory
        .map(0x3000, 4096, Permission::READ | Permission::WRITE)
        .unwrap();
    for (i, bytes) in MSVC_WIN32_MORTON.iter().enumerate() {
        e.memory.write_code(CODE + 256 * i as u64, bytes).unwrap();
    }
    let basis = (0..32).map(|b| (1u64 << b, 1u64 << ((b + 11) % 32), 1u64 << b));
    let saved = [Register::EBX, Register::EBP, Register::ESI, Register::EDI];
    for (x, y, q) in basis.chain([
        (0, 0, 0),
        (0xffffffff, 0xffffffff, 0xffffffff),
        (0x123456, 0xabcd, 0x6dab4913),
    ]) {
        let answers = [
            pack(&[x, y], 16),
            unpack(q, 2, 0, 16) | (unpack(q, 2, 1, 16) << 16),
        ];
        for (i, arg) in [x, q].into_iter().enumerate() {
            let cookie = 0xa5c01234 ^ arg;
            for (j, r) in saved.into_iter().enumerate() {
                e.reg_write(r, cookie ^ j as u64);
            }
            e.reg_write(Register::EAX, !cookie & 0xffff_ffff);
            e.reg_write(Register::ESP, SP);
            e.memory.write_u32(SP, DONE as u32).unwrap();
            e.memory.write_u32(SP + 4, arg as u32).unwrap();
            e.memory.write_u32(SP + 8, y as u32).unwrap();
            let stop = e
                .emu_start_with_reason(CODE + 256 * i as u64, DONE, 0, 64, &mut NoHooks)
                .unwrap();
            assert_eq!(stop, RunStop::Until);
            // RIP is the public instruction-pointer register in every guest mode.
            assert_eq!(e.reg_read(Register::RIP), DONE);
            assert_eq!(e.reg_read(Register::ESP), SP + 4);
            assert_eq!(
                e.reg_read(Register::EAX),
                answers[i],
                "Win32 leaf {i}, args {arg:x}, {y:x}"
            );
            for (j, r) in saved.into_iter().enumerate() {
                assert_eq!(e.reg_read(r), cookie ^ j as u64);
            }
        }
    }
}

/// Compare each budget stop to a fresh engine run directly to the independently
/// decoded boundary. Matching the final scalar alone would miss transient damage
/// to registers, flags or the stack that a later instruction happens to overwrite.
#[test]
fn sliced_morton_pack2_matches_address_stops_at_each_boundary() {
    use Register::*;
    use iced_x86::{Decoder, DecoderOptions};
    use remu64::{RunStop, hooks::NoHooks};

    const START: u64 = 0x1000;
    const DONE: u64 = START + 0xf00;
    const STACK: u64 = 0x3000;
    let regs = [
        RAX, RBX, RCX, RDX, RSI, RDI, RBP, RSP, R8, R9, R10, R11, R12, R13, R14, R15, RIP, RFLAGS,
    ];
    for (width, mode, code, sp) in [
        (32, EngineMode::Mode32, MSVC_WIN32_MORTON[0], STACK + 0x80c),
        (64, EngineMode::Mode64, MSVC_MORTON[0], STACK + 0x808),
    ] {
        // Both leaves are straight-line arithmetic followed by a return.
        let mut decoder = Decoder::with_ip(width, code, START, DecoderOptions::NONE);
        let mut boundaries = Vec::new();
        while decoder.can_decode() {
            let insn = decoder.decode();
            assert!(!insn.is_invalid());
            boundaries.push(insn.ip());
        }
        let instructions = boundaries.len();
        assert!(instructions > 3);
        boundaries.push(DONE);

        for (x, y) in [
            (0u32, 0u32),
            (1, 2),
            (0xffff, 0xaaaa),
            (0x123456, 0xabcd),
            (u32::MAX, u32::MAX),
        ] {
            let fresh = || {
                let mut e = Engine::new(mode);
                e.memory
                    .map(START, 4096, Permission::READ | Permission::EXEC)
                    .unwrap();
                e.memory
                    .map(STACK, 4096, Permission::READ | Permission::WRITE)
                    .unwrap();
                e.memory.write_code(START, code).unwrap();
                e.memory.write(STACK, &[0x5a; 4096]).unwrap();
                for (i, r) in [RBX, RBP, RSI, RDI].into_iter().enumerate() {
                    e.reg_write(r, 0xa5c0_0000 + i as u64);
                }
                if width == 64 {
                    e.reg_write(RCX, x.into());
                    e.reg_write(RDX, y.into());
                    e.reg_write(RSP, sp);
                    e.memory.write_u64(sp, DONE).unwrap();
                } else {
                    e.reg_write(ESP, sp);
                    e.memory.write_u32(sp, DONE as u32).unwrap();
                    e.memory.write_u32(sp + 4, x).unwrap();
                    e.memory.write_u32(sp + 8, y).unwrap();
                }
                e
            };
            for budget in 1..=3 {
                let mut sliced = fresh();
                let mut retired = 0;
                let mut pc = START;
                while retired < instructions {
                    retired = (retired + budget).min(instructions);
                    let target = boundaries[retired];
                    let reason = sliced
                        .emu_start_with_reason(pc, DONE, 0, budget, &mut NoHooks)
                        .unwrap();
                    let expected_stop = if target == DONE {
                        RunStop::Until
                    } else {
                        RunStop::InstructionLimit
                    };
                    assert_eq!(
                        reason, expected_stop,
                        "width={width}, budget={budget}, retired={retired}"
                    );
                    pc = sliced.reg_read(RIP);
                    assert_eq!(
                        pc, target,
                        "width={width}, budget={budget}, retired={retired}"
                    );

                    let mut reference = fresh();
                    assert_eq!(
                        reference
                            .emu_start_with_reason(START, target, 0, instructions + 1, &mut NoHooks)
                            .unwrap(),
                        RunStop::Until
                    );
                    for reg in regs {
                        assert_eq!(
                            sliced.reg_read(reg),
                            reference.reg_read(reg),
                            "{reg:?}: width={width}, budget={budget}, retired={retired}"
                        );
                    }
                    let mut actual = [0; 4096];
                    let mut expected = [0; 4096];
                    sliced.memory.read(STACK, &mut actual).unwrap();
                    reference.memory.read(STACK, &mut expected).unwrap();
                    assert!(
                        actual == expected,
                        "stack: width={width}, budget={budget}, retired={retired}"
                    );
                }
                assert_eq!(sliced.reg_read(EAX), pack(&[x.into(), y.into()], 16));
                assert_eq!(sliced.reg_read(RSP), sp + u64::from(width / 8));
            }
        }
    }
}
