//! Every sub-width register name, written and read back against a parent
//! whose bytes are all distinguishable.
//!
//! `CpuState::try_write_reg` writes each name through its *own* match arm, so
//! the width rule is spelled out once per name rather than once per width:
//! sixty-eight separate copies of it, of which the differential oracle only
//! ever exercises the ones some instruction in its roster happens to name.
//! The 2026-09-08 mutation sweep of `cpu.rs` measured exactly that hole — 165
//! survivors in `try_write_reg`, with the whole of `R8`-`R15` and `BH`, `CH`,
//! `SIL`, `DIL`, `BPL`, `SPL` having *no* mutation caught at all. These arms
//! are on the live path: `Engine::write_operand` calls `write_reg` with the
//! decoded destination for every instruction that writes a sub-width register.
//!
//! # The rule, and why the wrong test cannot see it
//!
//! It is asymmetric. A 32-bit name (`EAX`, `R8D`) **zeroes** bits 63:32 of the
//! parent; a 16- or 8-bit name (`AX`, `AL`, `AH`, `R8W`, `R8B`) **preserves**
//! everything outside the bytes it names. So a test that writes a register
//! whose parent is already zero — which is what a freshly constructed
//! `CpuState` hands you, and what an instruction test almost always starts
//! from — agrees with a `try_write_reg` that has the rule exactly backwards.
//! `value & 0xFFFFFFFF` and `value | 0xFFFFFFFF` differ only when something
//! above or beside the written bytes is non-zero.
//!
//! Hence the shape here: **seed all sixteen parents with a value whose every
//! byte is distinct and is neither `0x00` nor `0xFF` before each write**, then
//! assert the whole 64-bit parent, and assert the other fifteen parents did
//! not move. The expected value is built by *splicing bytes*, not by
//! re-deriving the source's mask arithmetic, so the test states the rule
//! independently rather than restating the implementation.
//!
//! This is an API test and not an oracle case on purpose. The rule under test
//! is a property of the accessor across all sixty-eight names at once; an
//! oracle case can only reach the names its one encoding happens to spell, and
//! it is the arithmetic of the *other* sixty-seven that survived the sweep.

use remu64::{Engine, EngineMode, OwnedMemory, Register as R};

/// The sixteen 64-bit registers, in the order the seeds index them.
const PARENTS: [R; 16] = [
    R::RAX,
    R::RBX,
    R::RCX,
    R::RDX,
    R::RSI,
    R::RDI,
    R::RBP,
    R::RSP,
    R::R8,
    R::R9,
    R::R10,
    R::R11,
    R::R12,
    R::R13,
    R::R14,
    R::R15,
];

/// Which bytes of the parent a name owns, and what it does to the rest.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Width {
    /// The whole 64 bits.
    Full,
    /// Bytes 3:0, and bytes 7:4 are cleared.
    Dword,
    /// Bytes 1:0, and the rest is preserved.
    Word,
    /// Byte 0, and the rest is preserved.
    LowByte,
    /// Byte 1, and the rest is preserved.
    HighByte,
}

/// Every name `try_write_reg` routes to a general-purpose register, with the
/// index of its parent in `PARENTS` and the width rule it must obey.
const NAMES: &[(R, usize, Width)] = &[
    (R::RAX, 0, Width::Full),
    (R::RBX, 1, Width::Full),
    (R::RCX, 2, Width::Full),
    (R::RDX, 3, Width::Full),
    (R::RSI, 4, Width::Full),
    (R::RDI, 5, Width::Full),
    (R::RBP, 6, Width::Full),
    (R::RSP, 7, Width::Full),
    (R::R8, 8, Width::Full),
    (R::R9, 9, Width::Full),
    (R::R10, 10, Width::Full),
    (R::R11, 11, Width::Full),
    (R::R12, 12, Width::Full),
    (R::R13, 13, Width::Full),
    (R::R14, 14, Width::Full),
    (R::R15, 15, Width::Full),
    (R::EAX, 0, Width::Dword),
    (R::EBX, 1, Width::Dword),
    (R::ECX, 2, Width::Dword),
    (R::EDX, 3, Width::Dword),
    (R::ESI, 4, Width::Dword),
    (R::EDI, 5, Width::Dword),
    (R::EBP, 6, Width::Dword),
    (R::ESP, 7, Width::Dword),
    (R::R8D, 8, Width::Dword),
    (R::R9D, 9, Width::Dword),
    (R::R10D, 10, Width::Dword),
    (R::R11D, 11, Width::Dword),
    (R::R12D, 12, Width::Dword),
    (R::R13D, 13, Width::Dword),
    (R::R14D, 14, Width::Dword),
    (R::R15D, 15, Width::Dword),
    (R::AX, 0, Width::Word),
    (R::BX, 1, Width::Word),
    (R::CX, 2, Width::Word),
    (R::DX, 3, Width::Word),
    (R::SI, 4, Width::Word),
    (R::DI, 5, Width::Word),
    (R::BP, 6, Width::Word),
    (R::SP, 7, Width::Word),
    (R::R8W, 8, Width::Word),
    (R::R9W, 9, Width::Word),
    (R::R10W, 10, Width::Word),
    (R::R11W, 11, Width::Word),
    (R::R12W, 12, Width::Word),
    (R::R13W, 13, Width::Word),
    (R::R14W, 14, Width::Word),
    (R::R15W, 15, Width::Word),
    (R::AL, 0, Width::LowByte),
    (R::BL, 1, Width::LowByte),
    (R::CL, 2, Width::LowByte),
    (R::DL, 3, Width::LowByte),
    (R::SIL, 4, Width::LowByte),
    (R::DIL, 5, Width::LowByte),
    (R::BPL, 6, Width::LowByte),
    (R::SPL, 7, Width::LowByte),
    (R::R8B, 8, Width::LowByte),
    (R::R9B, 9, Width::LowByte),
    (R::R10B, 10, Width::LowByte),
    (R::R11B, 11, Width::LowByte),
    (R::R12B, 12, Width::LowByte),
    (R::R13B, 13, Width::LowByte),
    (R::R14B, 14, Width::LowByte),
    (R::R15B, 15, Width::LowByte),
    (R::AH, 0, Width::HighByte),
    (R::BH, 1, Width::HighByte),
    (R::CH, 2, Width::HighByte),
    (R::DH, 3, Width::HighByte),
];

/// The value written in every case.
///
/// Chosen so that each mutation of the arms has somewhere to show: bits above
/// 32 are set (so a 32-bit write that fails to truncate leaks), the low byte
/// is `0x57` and the low word `0x1357` (so `value | 0xFF` and `value | 0xFFFF`
/// are not the same number as the value itself), and no byte is `0x00`, so a
/// shift that goes the wrong way lands on a zero the true result never has.
const VALUE: u64 = 0xDEAD_BEEF_CAFE_1357;

/// A seed for parent `index`: eight distinct bytes, none of them `0x00` or
/// `0xFF`, and distinct between parents.
///
/// `0xFF` matters as much as `0x00` does — a preserve-mask whose `&` became
/// `|` is invisible over a parent that is already all ones, exactly as a
/// zeroing rule is invisible over a parent that is already zero.
fn seed_for(index: usize) -> u64 {
    let i = index as u8;
    u64::from_le_bytes([
        0x71 + i,
        0x62 + i,
        0x53 + i,
        0x44 + i,
        0x35 + i,
        0x26 + i,
        0x17 + i,
        0x08 + i,
    ])
}

/// What the parent must hold after `value` is written through a name of this
/// width, stated by splicing bytes rather than by masking.
fn spliced(seed: u64, value: u64, width: Width) -> u64 {
    let mut bytes = seed.to_le_bytes();
    let v = value.to_le_bytes();
    match width {
        Width::Full => return value,
        Width::Dword => {
            bytes[0..4].copy_from_slice(&v[0..4]);
            bytes[4..8].fill(0);
        }
        Width::Word => bytes[0..2].copy_from_slice(&v[0..2]),
        Width::LowByte => bytes[0] = v[0],
        Width::HighByte => bytes[1] = v[0],
    }
    u64::from_le_bytes(bytes)
}

/// What reading a name of this width out of a parent holding `parent` must
/// give: the named bytes, zero-extended.
fn narrowed(parent: u64, width: Width) -> u64 {
    let b = parent.to_le_bytes();
    match width {
        Width::Full => parent,
        Width::Dword => u64::from(u32::from_le_bytes([b[0], b[1], b[2], b[3]])),
        Width::Word => u64::from(u16::from_le_bytes([b[0], b[1]])),
        Width::LowByte => u64::from(b[0]),
        Width::HighByte => u64::from(b[1]),
    }
}

fn seeded() -> Engine<OwnedMemory> {
    let mut engine = Engine::new(EngineMode::Mode64);
    for (index, parent) in PARENTS.iter().enumerate() {
        engine.reg_write(*parent, seed_for(index));
    }
    engine
}

/// The table itself has to be right, or every assertion below is vacuous.
#[test]
fn the_table_names_every_general_purpose_register_exactly_once() {
    assert_eq!(
        NAMES.len(),
        68,
        "16 + 16 + 16 + 16 low bytes + 4 high bytes"
    );
    for (i, (name, _, _)) in NAMES.iter().enumerate() {
        for (other, _, _) in &NAMES[i + 1..] {
            assert_ne!(name, other, "{name:?} appears twice");
        }
    }
    for (name, index, _) in NAMES {
        assert_eq!(
            name.parent_64(),
            Some(PARENTS[*index]),
            "{name:?} is filed under the wrong parent"
        );
    }
}

/// The whole of the write rule, one name at a time, over a parent whose every
/// byte is distinguishable and whose fifteen neighbours are too.
#[test]
fn every_sub_width_name_writes_its_own_bytes_and_only_its_own() {
    for (name, index, width) in NAMES {
        let mut engine = seeded();
        engine.reg_write(*name, VALUE);

        let expected = spliced(seed_for(*index), VALUE, *width);
        assert_eq!(
            engine.reg_read(PARENTS[*index]),
            expected,
            "writing {VALUE:#018x} to {name:?} over a parent of {:#018x}",
            seed_for(*index)
        );

        for (other, parent) in PARENTS.iter().enumerate() {
            if other == *index {
                continue;
            }
            assert_eq!(
                engine.reg_read(*parent),
                seed_for(other),
                "writing {name:?} moved {parent:?}"
            );
        }
    }
}

/// The same write seen through the narrow name, which is the read half of the
/// rule and has arms of its own.
#[test]
fn every_sub_width_name_reads_back_what_was_written_through_it() {
    for (name, index, width) in NAMES {
        let mut engine = seeded();
        engine.reg_write(*name, VALUE);
        let parent = spliced(seed_for(*index), VALUE, *width);
        assert_eq!(
            engine.reg_read(*name),
            narrowed(parent, *width),
            "reading {name:?} back after writing {VALUE:#018x} through it"
        );
    }
}

/// The read arms alone, against a parent nothing narrow has touched.
///
/// `AH`, `BH`, `CH` and `DH` shift the parent down by eight before truncating,
/// and the sweep found the `CH` and `DH` shifts untested — a `<<` there reads
/// the wrong byte of the right register, which is the quietest possible way to
/// be wrong.
#[test]
fn every_sub_width_name_reads_its_own_bytes_out_of_a_seeded_parent() {
    let engine = seeded();
    for (name, index, width) in NAMES {
        assert_eq!(
            engine.reg_read(*name),
            narrowed(seed_for(*index), *width),
            "reading {name:?} out of a parent holding {:#018x}",
            seed_for(*index)
        );
    }
}

/// The asymmetry stated on its own, because it is the thing a zero-initialised
/// fixture cannot see: 32 bits clear the top half, 16 and 8 do not.
#[test]
fn a_dword_write_clears_the_upper_half_and_a_word_or_byte_write_does_not() {
    for (name, index, width) in NAMES {
        let mut engine = seeded();
        engine.reg_write(*name, VALUE);
        let upper = engine.reg_read(PARENTS[*index]) >> 32;
        match width {
            Width::Full => assert_eq!(upper, VALUE >> 32, "{name:?}"),
            Width::Dword => assert_eq!(upper, 0, "{name:?} must zero bits 63:32"),
            Width::Word | Width::LowByte | Width::HighByte => assert_eq!(
                upper,
                seed_for(*index) >> 32,
                "{name:?} must leave bits 63:32 alone"
            ),
        }
    }
}
