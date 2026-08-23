//! Hand-written pins for the SSE4.1 blend and insert instructions, covering the
//! two things the differential harness cannot express because it uses XMM0 as
//! both destination and implicit mask:
//!
//! * the variable blends (PBLENDVB, BLENDVPS) select each lane from the high bit
//!   of the corresponding XMM0 lane, and XMM0 here is held *independent* of the
//!   destination, so a `dst`/`src` swap or a wrong mask-bit position cannot hide
//!   behind the two being equal; and
//! * INSERTPS applies its `zmask` *after* the insert, so a zmask bit covering the
//!   inserted lane clears it — a case a zero zmask never reaches.

use iced_x86::code_asm::*;
use remu64::{Engine, EngineMode, Permission, Register, memory::MemoryTrait as _};

const CODE: u64 = 0x1000;

fn engine() -> Engine<remu64::OwnedMemory> {
    let mut engine = Engine::new(EngineMode::Mode64);
    engine.memory.map(CODE, 0x1000, Permission::ALL).unwrap();
    engine.reg_write(Register::RSP, 0x1_0000);
    engine
}

fn assemble(f: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>) -> Vec<u8> {
    let mut a = CodeAssembler::new(64).expect("assembler init");
    f(&mut a).expect("assemble");
    a.assemble(CODE).expect("encode")
}

/// Pack 16 little-endian bytes into a u128 (byte `i` at bits `i*8`).
fn bytes_u128(b: [u8; 16]) -> u128 {
    let mut v = 0u128;
    for (i, byte) in b.iter().enumerate() {
        v |= (*byte as u128) << (i * 8);
    }
    v
}

/// Pack 4 little-endian dwords into a u128 (dword `i` at bits `i*32`).
fn dwords_u128(d: [u32; 4]) -> u128 {
    let mut v = 0u128;
    for (i, dw) in d.iter().enumerate() {
        v |= (*dw as u128) << (i * 32);
    }
    v
}

#[test]
fn pblendvb_selects_per_byte_from_an_independent_xmm0_mask() {
    // dst = xmm2, src = xmm1, mask = xmm0 (all three distinct).
    let dst = bytes_u128(std::array::from_fn(|i| i as u8)); // 0x00..0x0F
    let src = bytes_u128(std::array::from_fn(|i| 0xF0 + i as u8)); // 0xF0..0xFF
    // High bit set on even byte lanes -> take src; clear on odd -> keep dst.
    let mask = bytes_u128(std::array::from_fn(
        |i| if i % 2 == 0 { 0x80 } else { 0x00 },
    ));

    let mut engine = engine();
    engine.xmm_write(Register::XMM0, mask);
    engine.xmm_write(Register::XMM1, src);
    engine.xmm_write(Register::XMM2, dst);

    let code = assemble(|a| a.pblendvb(xmm2, xmm1));
    engine.memory.write(CODE, &code).unwrap();
    engine.emu_start(CODE, 0, 0, 1).unwrap();

    let expected = bytes_u128(std::array::from_fn(|i| {
        if i % 2 == 0 { 0xF0 + i as u8 } else { i as u8 }
    }));
    assert_eq!(engine.xmm_read(Register::XMM2), expected);
}

#[test]
fn blendvps_selects_per_dword_from_xmm0_bit31() {
    let dst = dwords_u128([0x1111_1111, 0x2222_2222, 0x3333_3333, 0x4444_4444]);
    let src = dwords_u128([0xAAAA_AAAA, 0xBBBB_BBBB, 0xCCCC_CCCC, 0xDDDD_DDDD]);
    // Bit 31 set on lanes 0 and 2 (low bits deliberately nonzero and different
    // from the destination, to prove only bit 31 is consulted).
    let mask = dwords_u128([0x8000_0001, 0x0000_0002, 0x8000_0003, 0x0000_0004]);

    let mut engine = engine();
    engine.xmm_write(Register::XMM0, mask);
    engine.xmm_write(Register::XMM1, src);
    engine.xmm_write(Register::XMM2, dst);

    let code = assemble(|a| a.blendvps(xmm2, xmm1));
    engine.memory.write(CODE, &code).unwrap();
    engine.emu_start(CODE, 0, 0, 1).unwrap();

    // lane0 = src, lane1 = dst, lane2 = src, lane3 = dst.
    let expected = dwords_u128([0xAAAA_AAAA, 0x2222_2222, 0xCCCC_CCCC, 0x4444_4444]);
    assert_eq!(engine.xmm_read(Register::XMM2), expected);
}

#[test]
fn insertps_inserts_then_applies_zmask() {
    // imm8 = 0x91: count_s = 2, count_d = 1, zmask = 0b0001.
    // tmp = src.dword[2]; dst.dword[1] = tmp; then zero dst.dword[0].
    let dst = dwords_u128([0x1111_1111, 0x2222_2222, 0x3333_3333, 0x4444_4444]);
    let src = dwords_u128([0xA0A0_A0A0, 0xB0B0_B0B0, 0xC0C0_C0C0, 0xD0D0_D0D0]);

    let mut engine = engine();
    engine.xmm_write(Register::XMM1, src);
    engine.xmm_write(Register::XMM2, dst);

    let code = assemble(|a| a.insertps(xmm2, xmm1, 0x91));
    engine.memory.write(CODE, &code).unwrap();
    engine.emu_start(CODE, 0, 0, 1).unwrap();

    // dword0 zeroed, dword1 <- src.dword[2] (0xC0C0_C0C0), dword2/3 unchanged.
    let expected = dwords_u128([0x0000_0000, 0xC0C0_C0C0, 0x3333_3333, 0x4444_4444]);
    assert_eq!(engine.xmm_read(Register::XMM2), expected);
}

#[test]
fn insertps_zmask_clears_the_lane_it_just_inserted() {
    // imm8 = 0x01: count_s = 0, count_d = 0, zmask = 0b0001. The insert targets
    // dword0 and the zmask then clears dword0, so the inserted value must lose:
    // this is the whole point of applying zmask AFTER the insert.
    let dst = dwords_u128([0x1111_1111, 0x2222_2222, 0x3333_3333, 0x4444_4444]);
    let src = dwords_u128([0xA0A0_A0A0, 0xB0B0_B0B0, 0xC0C0_C0C0, 0xD0D0_D0D0]);

    let mut engine = engine();
    engine.xmm_write(Register::XMM1, src);
    engine.xmm_write(Register::XMM2, dst);

    let code = assemble(|a| a.insertps(xmm2, xmm1, 0x01));
    engine.memory.write(CODE, &code).unwrap();
    engine.emu_start(CODE, 0, 0, 1).unwrap();

    let expected = dwords_u128([0x0000_0000, 0x2222_2222, 0x3333_3333, 0x4444_4444]);
    assert_eq!(engine.xmm_read(Register::XMM2), expected);
}
