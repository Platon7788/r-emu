//! PINSRB/PINSRD/PINSRQ/PEXTRB/PEXTRD/PEXTRQ/EXTRACTPS (SSE4.1, legacy XMM
//! forms) — hand-verified against the Intel SDM, since these GPR<->XMM lane
//! movers don't fit the differential harness's `Case::packed` (XMM->XMM) or
//! `Case::float_to_gpr` (float sources, wrong operand semantics for an
//! integer lane move) shapes.
//!
//! Reference semantics (Intel SDM Vol. 2):
//!
//! * `PINSRB xmm1, r32/m8, imm8` (66 0F 3A 20 /r ib): inserts the low 8 bits
//!   of r32/m8 into XMM byte lane `imm8[3:0]`; every other byte of the
//!   destination is unchanged.
//! * `PINSRD xmm1, r32/m32, imm8` (66 0F 3A 22 /r ib): inserts r32/m32 into
//!   XMM dword lane `imm8[1:0]`; every other dword is unchanged.
//! * `PINSRQ xmm1, r64/m64, imm8` (66 REX.W 0F 3A 22 /r ib): inserts r64/m64
//!   into XMM qword lane `imm8[0]`; the other qword is unchanged.
//! * `PEXTRB r32/m8, xmm1, imm8` (66 0F 3A 14 /r ib): moves XMM byte lane
//!   `imm8[3:0]` to r32 (zero-extended) or m8.
//! * `PEXTRD r32/m32, xmm1, imm8` (66 0F 3A 16 /r ib): moves XMM dword lane
//!   `imm8[1:0]` to r32 or m32.
//! * `PEXTRQ r64/m64, xmm1, imm8` (66 REX.W 0F 3A 16 /r ib): moves XMM qword
//!   lane `imm8[0]` to r64 or m64.
//! * `EXTRACTPS r32/m32, xmm1, imm8` (66 0F 3A 17 /r ib): the float-domain
//!   twin of PEXTRD — same dword-lane move, same encoding shape, imm8[1:0].
//!
//! All operand-0 GPR encodings below use EAX/RAX (register number 0) and all
//! operand-1 (insert) / operand-0 (extract) memory encodings address
//! `[rbx]` (ModRM.rm = 3, mod = 00, no SIB, no displacement), with RBX
//! pointing at the DATA page. The XMM operand is always XMM0 (register
//! number 0), so every register-form ModRM byte below is 0xC0 and every
//! memory-form ModRM byte is 0x03.

use remu64::{Engine, EngineMode, Permission, Register, memory::MemoryTrait as _};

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

fn run(engine: &mut Engine<remu64::OwnedMemory>, code: &[u8], count: usize) {
    engine.memory.write(CODE, code).unwrap();
    engine.emu_start(CODE, 0, 0, count).unwrap();
}

// ------------------------------------------------------------------ PINSRB

/// `66 0F 3A 20 C0 ib` -> `pinsrb xmm0, eax, imm8`.
fn pinsrb_reg(imm8: u8) -> Vec<u8> {
    vec![0x66, 0x0F, 0x3A, 0x20, 0xC0, imm8]
}

/// `66 0F 3A 20 03 ib` -> `pinsrb xmm0, byte ptr [rbx], imm8`.
const PINSRB_MEM: [u8; 5] = [0x66, 0x0F, 0x3A, 0x20, 0x03];

#[test]
fn pinsrb_inserts_the_low_byte_of_a_gpr_leaving_other_lanes_untouched() {
    let mut engine = engine();
    engine.xmm_write(Register::XMM0, 0x1122_3344_5566_7788_99AA_BBCC_DDEE_FF00);
    // Low 8 bits of EAX go in; the rest of EAX must be ignored.
    engine.reg_write(Register::RAX, 0xFFFF_FFFF_FFFF_FFAB);

    // Byte lane 5 counts from the least-significant byte, so it lands inside
    // the 0xEEFF00 tail of the initial pattern above.
    run(&mut engine, &pinsrb_reg(5), 1);

    let xmm = engine.xmm_read(Register::XMM0);
    let mut expected: u128 = 0x1122_3344_5566_7788_99AA_BBCC_DDEE_FF00;
    expected &= !(0xFFu128 << (5 * 8));
    expected |= 0xABu128 << (5 * 8);
    assert_eq!(xmm, expected);
}

#[test]
fn pinsrb_masks_the_index_to_its_low_four_bits() {
    // imm8 = 0xF0 | 2: bits [7:4] are reserved/ignored, only lane 2 is used.
    let mut engine = engine();
    engine.xmm_write(Register::XMM0, 0);
    engine.reg_write(Register::RAX, 0x7E);

    run(&mut engine, &pinsrb_reg(0xF2), 1);

    assert_eq!(engine.xmm_read(Register::XMM0), 0x7Eu128 << (2 * 8));
}

#[test]
fn pinsrb_reads_the_low_byte_from_memory() {
    let mut engine = engine();
    engine.memory.write_u8(DATA, 0xCD).unwrap();
    engine.reg_write(Register::RBX, DATA);
    engine.xmm_write(Register::XMM0, 0);

    let mut code = PINSRB_MEM.to_vec();
    code.push(0); // imm8 = 0 -> byte lane 0
    run(&mut engine, &code, 1);

    assert_eq!(engine.xmm_read(Register::XMM0), 0xCD);
}

// ------------------------------------------------------------------ PINSRD

/// `66 0F 3A 22 C0 ib` -> `pinsrd xmm0, eax, imm8`.
fn pinsrd_reg(imm8: u8) -> Vec<u8> {
    vec![0x66, 0x0F, 0x3A, 0x22, 0xC0, imm8]
}

/// `66 0F 3A 22 03 ib` -> `pinsrd xmm0, dword ptr [rbx], imm8`.
fn pinsrd_mem(imm8: u8) -> Vec<u8> {
    vec![0x66, 0x0F, 0x3A, 0x22, 0x03, imm8]
}

#[test]
fn pinsrd_inserts_a_dword_leaving_other_lanes_untouched() {
    let mut engine = engine();
    engine.xmm_write(Register::XMM0, 0x1111_1111_2222_2222_3333_3333_4444_4444);
    engine.reg_write(Register::RAX, 0xDEAD_BEEF);

    run(&mut engine, &pinsrd_reg(2), 1); // lane 2 -> the "3333_3333" dword

    let xmm = engine.xmm_read(Register::XMM0);
    assert_eq!(
        xmm, 0x1111_1111_DEAD_BEEF_3333_3333_4444_4444,
        "dword lane 2 is now DEADBEEF; lanes 0, 1 and 3 are untouched"
    );
}

#[test]
fn pinsrd_masks_the_index_to_its_low_two_bits() {
    // imm8 = 0xFC | 3: bits [7:2] are reserved/ignored, only lane 3 is used.
    let mut engine = engine();
    engine.xmm_write(Register::XMM0, 0);
    engine.reg_write(Register::RAX, 0x1234_5678);

    run(&mut engine, &pinsrd_reg(0xF3), 1);

    assert_eq!(engine.xmm_read(Register::XMM0), 0x1234_5678u128 << 96);
}

#[test]
fn pinsrd_reads_a_dword_from_memory() {
    let mut engine = engine();
    engine.memory.write_u32(DATA, 0xCAFE_BABE).unwrap();
    engine.reg_write(Register::RBX, DATA);
    engine.xmm_write(Register::XMM0, 0xFFFF_FFFF_0000_0000_0000_0000_0000_0000);

    run(&mut engine, &pinsrd_mem(1), 1); // lane 1

    assert_eq!(
        engine.xmm_read(Register::XMM0),
        0xFFFF_FFFF_0000_0000_CAFE_BABE_0000_0000
    );
}

// ------------------------------------------------------------------ PINSRQ

/// `66 48 0F 3A 22 C0 ib` -> `pinsrq xmm0, rax, imm8` (REX.W set).
fn pinsrq_reg(imm8: u8) -> Vec<u8> {
    vec![0x66, 0x48, 0x0F, 0x3A, 0x22, 0xC0, imm8]
}

#[test]
fn pinsrq_inserts_a_full_qword_leaving_the_other_qword_untouched() {
    let mut engine = engine();
    engine.xmm_write(Register::XMM0, 0x1111_1111_1111_1111_2222_2222_2222_2222);
    engine.reg_write(Register::RAX, 0x8000_0000_0000_0001); // MSB set: no accidental masking

    run(&mut engine, &pinsrq_reg(0), 1); // lane 0 -> low qword

    assert_eq!(
        engine.xmm_read(Register::XMM0),
        0x1111_1111_1111_1111_8000_0000_0000_0001
    );

    run(&mut engine, &pinsrq_reg(1), 1); // lane 1 -> high qword

    assert_eq!(
        engine.xmm_read(Register::XMM0),
        0x8000_0000_0000_0001_8000_0000_0000_0001
    );
}

// ------------------------------------------------------------------ PEXTRB

/// `66 0F 3A 14 C0 ib` -> `pextrb eax, xmm0, imm8`.
fn pextrb_reg(imm8: u8) -> Vec<u8> {
    vec![0x66, 0x0F, 0x3A, 0x14, 0xC0, imm8]
}

#[test]
fn pextrb_extracts_a_byte_lane_zero_extended_into_the_full_gpr() {
    let mut engine = engine();
    engine.xmm_write(
        Register::XMM0,
        0x00_AB_00_00_00_00_00_00_00_00_00_00_00_00_00_00u128,
    );
    // Prime RAX with all-ones so a missed zero-extend would be visible.
    engine.reg_write(Register::RAX, u64::MAX);

    run(&mut engine, &pextrb_reg(14), 1); // lane 14 holds 0xAB above

    assert_eq!(
        engine.reg_read(Register::RAX),
        0xAB,
        "PEXTRB zero-extends the byte to the full 64-bit register"
    );
}

#[test]
fn pextrb_writes_exactly_one_byte_to_memory() {
    let mut engine = engine();
    engine.memory.write(DATA, &[0xFF; 4]).unwrap();
    engine.reg_write(Register::RBX, DATA + 1); // land in the middle of the filler
    engine.xmm_write(Register::XMM0, 0x99);

    // `66 0F 3A 14 43 01` -> pextrb byte ptr [rbx], xmm0, imm8=0.
    // ModRM.rm = 3 (rbx) still addresses [rbx] with mod=00, but RBX itself was
    // bumped by 1 above, not the encoding.
    let code = [0x66, 0x0F, 0x3A, 0x14, 0x03, 0x00];
    run(&mut engine, &code, 1);

    let mut bytes = [0u8; 4];
    engine.memory.read(DATA, &mut bytes).unwrap();
    assert_eq!(
        bytes,
        [0xFF, 0x99, 0xFF, 0xFF],
        "only the addressed byte changed"
    );
}

// ------------------------------------------------------------------ PEXTRD

/// `66 0F 3A 16 C0 ib` -> `pextrd eax, xmm0, imm8`.
fn pextrd_reg(imm8: u8) -> Vec<u8> {
    vec![0x66, 0x0F, 0x3A, 0x16, 0xC0, imm8]
}

/// `66 0F 3A 16 03 ib` -> `pextrd dword ptr [rbx], xmm0, imm8`.
fn pextrd_mem(imm8: u8) -> Vec<u8> {
    vec![0x66, 0x0F, 0x3A, 0x16, 0x03, imm8]
}

#[test]
fn pextrd_extracts_a_dword_lane_zero_extended_into_the_full_gpr() {
    let mut engine = engine();
    engine.xmm_write(Register::XMM0, 0x0000_0000_9ABC_DEF0_0000_0000_0000_0000);
    engine.reg_write(Register::RCX, u64::MAX);
    // Use RCX to prove the write goes to whatever GPR the ModRM.rm names, not
    // just RAX by construction: encode ModRM.rm = 1 (ECX) instead of 0.
    let code = [0x66, 0x0F, 0x3A, 0x16, 0xC1, 2]; // reg=xmm0(0), rm=ecx(1), lane 2
    run(&mut engine, &code, 1);

    assert_eq!(
        engine.reg_read(Register::RCX),
        0x9ABC_DEF0,
        "PEXTRD zero-extends the dword to the full 64-bit register"
    );
}

#[test]
fn pextrd_masks_the_index_to_its_low_two_bits() {
    let mut engine = engine();
    engine.xmm_write(Register::XMM0, 0x1234_5678_0000_0000_0000_0000_0000_0000);
    engine.reg_write(Register::RAX, 0);

    run(&mut engine, &pextrd_reg(0xFF), 1); // 0xFF & 0x03 == 3 -> lane 3

    assert_eq!(engine.reg_read(Register::RAX), 0x1234_5678);
}

#[test]
fn pextrd_writes_exactly_four_bytes_to_memory() {
    let mut engine = engine();
    engine.memory.write(DATA, &[0xFFu8; 8]).unwrap();
    engine.reg_write(Register::RBX, DATA);
    engine.xmm_write(Register::XMM0, 0x0011_2233u128 << 32); // lane 1

    run(&mut engine, &pextrd_mem(1), 1);

    let mut bytes = [0u8; 8];
    engine.memory.read(DATA, &mut bytes).unwrap();
    assert_eq!(
        bytes,
        [0x33, 0x22, 0x11, 0x00, 0xFF, 0xFF, 0xFF, 0xFF],
        "little-endian dword written, upper 4 filler bytes untouched"
    );
}

// ------------------------------------------------------------------ PEXTRQ

/// `66 48 0F 3A 16 C0 ib` -> `pextrq rax, xmm0, imm8` (REX.W set).
fn pextrq_reg(imm8: u8) -> Vec<u8> {
    vec![0x66, 0x48, 0x0F, 0x3A, 0x16, 0xC0, imm8]
}

#[test]
fn pextrq_extracts_a_full_qword_with_no_masking() {
    let mut engine = engine();
    engine.xmm_write(Register::XMM0, 0x8000_0000_0000_0001_0000_0000_0000_0000);
    engine.reg_write(Register::RAX, 0);

    run(&mut engine, &pextrq_reg(1), 1); // lane 1 -> high qword

    assert_eq!(
        engine.reg_read(Register::RAX),
        0x8000_0000_0000_0001,
        "PEXTRQ writes all 64 bits, including a set MSB"
    );
}

// -------------------------------------------------------------- EXTRACTPS

/// `66 0F 3A 17 C0 ib` -> `extractps eax, xmm0, imm8`.
fn extractps_reg(imm8: u8) -> Vec<u8> {
    vec![0x66, 0x0F, 0x3A, 0x17, 0xC0, imm8]
}

#[test]
fn extractps_moves_the_raw_dword_bit_pattern_not_a_converted_value() {
    let pi: f32 = std::f32::consts::PI;
    let bits = pi.to_bits(); // 0x40490FDB

    let mut engine = engine();
    engine.xmm_write(Register::XMM0, (bits as u128) << 64); // lane 2
    engine.reg_write(Register::RAX, u64::MAX);

    run(&mut engine, &extractps_reg(2), 1);

    assert_eq!(
        engine.reg_read(Register::RAX),
        bits as u64,
        "EXTRACTPS moves PI's IEEE-754 bit pattern unchanged and zero-extends it"
    );
}

// --------------------------------------------------------- insert/extract round trip

#[test]
fn pinsrd_then_pextrd_round_trips_every_dword_lane() {
    for lane in 0..4u8 {
        let mut engine = engine();
        engine.xmm_write(Register::XMM0, 0);
        let value = 0x1000_0000 * (lane as u64 + 1);
        engine.reg_write(Register::RAX, value);

        run(&mut engine, &pinsrd_reg(lane), 1);

        // Clobber RAX between the two so PEXTRD can't just be reading back
        // what was never overwritten.
        engine.reg_write(Register::RAX, 0);
        run(&mut engine, &pextrd_reg(lane), 1);

        assert_eq!(
            engine.reg_read(Register::RAX),
            value,
            "round trip through lane {lane} failed"
        );
    }
}
