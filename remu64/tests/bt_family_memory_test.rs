//! BT/BTS/BTR/BTC with a memory destination and a *register* bit index —
//! hand-verified against the SDM's "bit string" addressing (Vol 1, §4.2)
//! rather than against real hardware.
//!
//! A differential case against the host CPU was judged impractical here: the
//! generic register-fuzzing harness in `tests/differential` never hands an
//! arbitrary-width memory operand to a GPR instruction (only x87/SSE cases
//! read/write a fixed, hand-placed scratch slot), and the whole point of this
//! addressing form is a bit index whose magnitude walks the effective address
//! away from the base operand — safely bounding that walk without also
//! trivializing the case would mean adding real plumbing to shared
//! differential infrastructure that every other case also depends on. A
//! hand-built instruction plus a byte-level memory check (the same style
//! `pcmpistri_test.rs` uses) verifies the same rule without that risk.
//!
//! The SDM rule: when the bit-base operand is memory and the bit-offset
//! operand is a register, the effective address is *not* the base operand's
//! own address with the offset wrapped modulo its width — it is
//! `base_address + (bit_offset >> 3)` using a floor (arithmetic) shift, so a
//! negative offset walks backward, and the bit tested/modified is
//! `bit_offset & 7` within that byte. Each case below picks an offset whose
//! naive "mod register width" bit and whose true "extended address" bit
//! disagree, so a regression to the old width-modulo behaviour flips both the
//! reported CF and, for BTS/BTR/BTC, the byte actually written.

use remu64::{Engine, EngineMode, Flags, Permission, Register, memory::MemoryTrait as _};

const CODE_BASE: u64 = 0x1000;
const DATA_BASE: u64 = 0x2000;
const DATA_LEN: usize = 0x1000;
/// RAX points here — offset chosen so both a forward and a backward
/// out-of-width displacement stay inside the mapped data page.
const PTR_OFF: usize = 0x100;

/// Build a data page filled with a sentinel byte, with specific offsets
/// (relative to `PTR_OFF`, signed so a negative one lands before it)
/// overridden — then run one `bt`/`bts`/`btr`/`btc [rax], ecx` and return the
/// resulting page plus RFLAGS.
fn run(op2: u8, ecx: u32, overrides: &[(i64, u8)]) -> (Vec<u8>, Flags) {
    const SENTINEL: u8 = 0xAA;
    let mut page = vec![SENTINEL; DATA_LEN];
    for &(rel, val) in overrides {
        page[(PTR_OFF as i64 + rel) as usize] = val;
    }

    let mut engine = Engine::new(EngineMode::Mode64);
    engine
        .memory
        .map(CODE_BASE, 0x1000, Permission::ALL)
        .unwrap();
    engine
        .memory
        .map(DATA_BASE, DATA_LEN, Permission::ALL)
        .unwrap();
    // bt/bts/btr/btc dword ptr [rax], ecx  (ModRM 0x08: mod=00 reg=ecx(001) rm=rax(000))
    let code = [0x0Fu8, op2, 0x08];
    engine.memory.write(CODE_BASE, &code).unwrap();
    engine.memory.write(DATA_BASE, &page).unwrap();
    engine.reg_write(Register::RAX, DATA_BASE + PTR_OFF as u64);
    engine.reg_write(Register::RCX, ecx as u64);

    engine
        .emu_start(CODE_BASE, CODE_BASE + code.len() as u64, 0, 0)
        .unwrap();

    engine.memory.read(DATA_BASE, &mut page).unwrap();
    (page, engine.cpu.rflags)
}

/// `40` (0x28) as a bit offset into a dword base: the wrong "mod 32" reading
/// tests bit 8 of the base dword itself (byte `PTR_OFF+1`, bit 0). The
/// correct "bit string" reading extends the address by `40 >> 3 = 5` bytes
/// and tests bit `40 & 7 = 0` of the byte at `PTR_OFF+5`, well outside the
/// base dword's own 4 bytes.
const FORWARD_INDEX: u32 = 40;

#[test]
fn bt_memory_reads_the_extended_address_not_the_base_dword() {
    // Base dword all zero (so the wrong reading sees CF=0); the true target
    // byte's bit 0 is set (so the right reading sees CF=1).
    let (page, flags) = run(
        0xA3,
        FORWARD_INDEX,
        &[(0, 0x00), (1, 0x00), (2, 0x00), (3, 0x00), (5, 0x01)],
    );

    assert!(
        flags.contains(Flags::CF),
        "BT must test bit 0 of the byte at base+5, which is set, not bit 8 of the base dword"
    );
    // BT never writes.
    assert_eq!(page[PTR_OFF + 5], 0x01, "BT must not modify memory");
}

#[test]
fn bts_memory_sets_the_extended_byte_and_leaves_the_base_dword_alone() {
    let (page, flags) = run(
        0xAB,
        FORWARD_INDEX,
        &[(0, 0x00), (1, 0x00), (2, 0x00), (3, 0x00), (5, 0x00)],
    );

    assert!(!flags.contains(Flags::CF), "the bit was 0 before BTS");
    assert_eq!(
        page[PTR_OFF + 5],
        0x01,
        "BTS must set bit 0 of the byte at base+5"
    );
    assert_eq!(
        page[PTR_OFF + 1],
        0x00,
        "BTS must not touch byte base+1 — that is where the old width-modulo \
         bug wrote instead"
    );
    assert_eq!(
        page[PTR_OFF], 0x00,
        "the base dword's low byte is untouched"
    );
}

#[test]
fn btr_memory_resets_the_extended_byte_and_leaves_the_base_dword_alone() {
    let (page, flags) = run(
        0xB3,
        FORWARD_INDEX,
        &[(0, 0xFF), (1, 0xFF), (2, 0xFF), (3, 0xFF), (5, 0xFF)],
    );

    assert!(flags.contains(Flags::CF), "the bit was 1 before BTR");
    assert_eq!(
        page[PTR_OFF + 5],
        0xFE,
        "BTR must reset bit 0 of the byte at base+5"
    );
    assert_eq!(
        page[PTR_OFF + 1],
        0xFF,
        "BTR must not touch byte base+1 — that is where the old width-modulo \
         bug wrote instead"
    );
}

#[test]
fn btc_memory_complements_the_extended_byte_and_leaves_the_base_dword_alone() {
    let (page, flags) = run(
        0xBB,
        FORWARD_INDEX,
        &[(0, 0x00), (1, 0x00), (2, 0x00), (3, 0x00), (5, 0x00)],
    );

    assert!(!flags.contains(Flags::CF), "the bit was 0 before BTC");
    assert_eq!(
        page[PTR_OFF + 5],
        0x01,
        "BTC must complement bit 0 of the byte at base+5"
    );
    assert_eq!(
        page[PTR_OFF + 1],
        0x00,
        "BTC must not touch byte base+1 — that is where the old width-modulo \
         bug wrote instead"
    );
}

/// A negative bit offset must walk the address *backward* via a floor
/// (arithmetic) shift, not wrap into some large positive displacement. `-8`
/// as a 32-bit register value: `byte_disp = -8 >> 3 = -1`, `bit_pos = -8 & 7
/// = 0`, so the true target is the byte immediately *before* the base
/// operand.
#[test]
fn btc_memory_with_negative_index_walks_the_address_backward() {
    let neg8_as_u32 = (-8i32) as u32;
    let (page, flags) = run(0xBB, neg8_as_u32, &[(-1, 0x00), (0, 0xFF)]);

    assert!(
        !flags.contains(Flags::CF),
        "the bit at base-1 was 0 before BTC"
    );
    assert_eq!(
        page[PTR_OFF - 1],
        0x01,
        "BTC with offset -8 must complement bit 0 of the byte one before the base address"
    );
    assert_eq!(
        page[PTR_OFF], 0xFF,
        "the base operand's own first byte must be untouched by a negative offset"
    );
}
