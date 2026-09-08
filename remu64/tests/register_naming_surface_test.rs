//! `Register::size`, `Register::parent_64` and `Display for CpuState`: the
//! three places the register *names* are described rather than used.
//!
//! None of the three has a caller inside this workspace. `size()` and
//! `parent_64()` are answers the engine never needs — it decodes with
//! `iced-x86` and asks *that* enum for widths — and `Display` is rendered by
//! whatever is driving the emulator, not by the emulator. They are public API
//! all the same, exported from the crate root and documented as the way a
//! consumer asks "how wide is this name?" and "do these two operands touch the
//! same storage?".
//!
//! Which is why the 2026-09-08 mutation sweep of `cpu.rs` could replace the
//! whole of `size()` with `0`, replace the whole of `parent_64()` with `None`,
//! delete any of its eighteen arms, or make `Display` render nothing at all,
//! and have all twenty-two of those survive a 483-test suite. Nothing was
//! looking. The tests below are exhaustive over all 148 variants, because a
//! table that covers "the interesting ones" is how the gap got here.

use remu64::{CpuState, Register as R};

const ALL: [R; 148] = [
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
    R::RIP,
    R::RFLAGS,
    R::CS,
    R::DS,
    R::ES,
    R::FS,
    R::GS,
    R::SS,
    R::EAX,
    R::EBX,
    R::ECX,
    R::EDX,
    R::ESI,
    R::EDI,
    R::EBP,
    R::ESP,
    R::R8D,
    R::R9D,
    R::R10D,
    R::R11D,
    R::R12D,
    R::R13D,
    R::R14D,
    R::R15D,
    R::AX,
    R::BX,
    R::CX,
    R::DX,
    R::SI,
    R::DI,
    R::BP,
    R::SP,
    R::R8W,
    R::R9W,
    R::R10W,
    R::R11W,
    R::R12W,
    R::R13W,
    R::R14W,
    R::R15W,
    R::AL,
    R::BL,
    R::CL,
    R::DL,
    R::AH,
    R::BH,
    R::CH,
    R::DH,
    R::SIL,
    R::DIL,
    R::BPL,
    R::SPL,
    R::R8B,
    R::R9B,
    R::R10B,
    R::R11B,
    R::R12B,
    R::R13B,
    R::R14B,
    R::R15B,
    R::XMM0,
    R::XMM1,
    R::XMM2,
    R::XMM3,
    R::XMM4,
    R::XMM5,
    R::XMM6,
    R::XMM7,
    R::XMM8,
    R::XMM9,
    R::XMM10,
    R::XMM11,
    R::XMM12,
    R::XMM13,
    R::XMM14,
    R::XMM15,
    R::XMM16,
    R::XMM17,
    R::XMM18,
    R::XMM19,
    R::XMM20,
    R::XMM21,
    R::XMM22,
    R::XMM23,
    R::XMM24,
    R::XMM25,
    R::XMM26,
    R::XMM27,
    R::XMM28,
    R::XMM29,
    R::XMM30,
    R::XMM31,
    R::YMM0,
    R::YMM1,
    R::YMM2,
    R::YMM3,
    R::YMM4,
    R::YMM5,
    R::YMM6,
    R::YMM7,
    R::YMM8,
    R::YMM9,
    R::YMM10,
    R::YMM11,
    R::YMM12,
    R::YMM13,
    R::YMM14,
    R::YMM15,
    R::YMM16,
    R::YMM17,
    R::YMM18,
    R::YMM19,
    R::YMM20,
    R::YMM21,
    R::YMM22,
    R::YMM23,
    R::YMM24,
    R::YMM25,
    R::YMM26,
    R::YMM27,
    R::YMM28,
    R::YMM29,
    R::YMM30,
    R::YMM31,
    R::K0,
    R::K1,
    R::K2,
    R::K3,
    R::K4,
    R::K5,
    R::K6,
    R::K7,
];

const XMM_NAMES: [R; 32] = [
    R::XMM0,
    R::XMM1,
    R::XMM2,
    R::XMM3,
    R::XMM4,
    R::XMM5,
    R::XMM6,
    R::XMM7,
    R::XMM8,
    R::XMM9,
    R::XMM10,
    R::XMM11,
    R::XMM12,
    R::XMM13,
    R::XMM14,
    R::XMM15,
    R::XMM16,
    R::XMM17,
    R::XMM18,
    R::XMM19,
    R::XMM20,
    R::XMM21,
    R::XMM22,
    R::XMM23,
    R::XMM24,
    R::XMM25,
    R::XMM26,
    R::XMM27,
    R::XMM28,
    R::XMM29,
    R::XMM30,
    R::XMM31,
];

const YMM_NAMES: [R; 32] = [
    R::YMM0,
    R::YMM1,
    R::YMM2,
    R::YMM3,
    R::YMM4,
    R::YMM5,
    R::YMM6,
    R::YMM7,
    R::YMM8,
    R::YMM9,
    R::YMM10,
    R::YMM11,
    R::YMM12,
    R::YMM13,
    R::YMM14,
    R::YMM15,
    R::YMM16,
    R::YMM17,
    R::YMM18,
    R::YMM19,
    R::YMM20,
    R::YMM21,
    R::YMM22,
    R::YMM23,
    R::YMM24,
    R::YMM25,
    R::YMM26,
    R::YMM27,
    R::YMM28,
    R::YMM29,
    R::YMM30,
    R::YMM31,
];

const MASK_NAMES: [R; 8] = [R::K0, R::K1, R::K2, R::K3, R::K4, R::K5, R::K6, R::K7];

const QWORD_NAMES: [R; 18] = [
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
    R::RIP,
    R::RFLAGS,
];

const DWORD_NAMES: [R; 16] = [
    R::EAX,
    R::EBX,
    R::ECX,
    R::EDX,
    R::ESI,
    R::EDI,
    R::EBP,
    R::ESP,
    R::R8D,
    R::R9D,
    R::R10D,
    R::R11D,
    R::R12D,
    R::R13D,
    R::R14D,
    R::R15D,
];

const WORD_NAMES: [R; 16] = [
    R::AX,
    R::BX,
    R::CX,
    R::DX,
    R::SI,
    R::DI,
    R::BP,
    R::SP,
    R::R8W,
    R::R9W,
    R::R10W,
    R::R11W,
    R::R12W,
    R::R13W,
    R::R14W,
    R::R15W,
];

const SEGMENT_NAMES: [R; 6] = [R::CS, R::DS, R::ES, R::FS, R::GS, R::SS];

const BYTE_NAMES: [R; 20] = [
    R::AL,
    R::BL,
    R::CL,
    R::DL,
    R::AH,
    R::BH,
    R::CH,
    R::DH,
    R::SIL,
    R::DIL,
    R::BPL,
    R::SPL,
    R::R8B,
    R::R9B,
    R::R10B,
    R::R11B,
    R::R12B,
    R::R13B,
    R::R14B,
    R::R15B,
];

/// Every 64-bit register and the narrower names that live inside it.
const FAMILIES: &[(R, &[R])] = &[
    (R::RAX, &[R::RAX, R::EAX, R::AX, R::AL, R::AH]),
    (R::RBX, &[R::RBX, R::EBX, R::BX, R::BL, R::BH]),
    (R::RCX, &[R::RCX, R::ECX, R::CX, R::CL, R::CH]),
    (R::RDX, &[R::RDX, R::EDX, R::DX, R::DL, R::DH]),
    (R::RSI, &[R::RSI, R::ESI, R::SI, R::SIL]),
    (R::RDI, &[R::RDI, R::EDI, R::DI, R::DIL]),
    (R::RBP, &[R::RBP, R::EBP, R::BP, R::BPL]),
    (R::RSP, &[R::RSP, R::ESP, R::SP, R::SPL]),
    (R::R8, &[R::R8, R::R8D, R::R8W, R::R8B]),
    (R::R9, &[R::R9, R::R9D, R::R9W, R::R9B]),
    (R::R10, &[R::R10, R::R10D, R::R10W, R::R10B]),
    (R::R11, &[R::R11, R::R11D, R::R11W, R::R11B]),
    (R::R12, &[R::R12, R::R12D, R::R12W, R::R12B]),
    (R::R13, &[R::R13, R::R13D, R::R13W, R::R13B]),
    (R::R14, &[R::R14, R::R14D, R::R14W, R::R14B]),
    (R::R15, &[R::R15, R::R15D, R::R15W, R::R15B]),
    (R::RIP, &[R::RIP]),
    (R::RFLAGS, &[R::RFLAGS]),
];

/// The eight groups below have to be a partition of `ALL`, or "exhaustive" is
/// a word rather than a property.
#[test]
fn the_width_groups_partition_every_register_name() {
    let mut seen: Vec<R> = Vec::new();
    for group in [
        XMM_NAMES.as_slice(),
        YMM_NAMES.as_slice(),
        MASK_NAMES.as_slice(),
        QWORD_NAMES.as_slice(),
        DWORD_NAMES.as_slice(),
        WORD_NAMES.as_slice(),
        SEGMENT_NAMES.as_slice(),
        BYTE_NAMES.as_slice(),
    ] {
        for name in group {
            assert!(!seen.contains(name), "{name:?} is in two width groups");
            assert!(ALL.contains(name), "{name:?} is not in ALL");
            seen.push(*name);
        }
    }
    assert_eq!(seen.len(), ALL.len(), "the groups do not cover ALL");
}

/// Width in bytes, for every name, from the name alone.
///
/// The two answers the doc comment singles out are asserted here with the
/// rest: a segment register is 2, because the name denotes the selector and
/// not the 8-byte base beside it, and `K0`-`K7` are 8, because an AVX-512BW
/// mask is 64 bits wide however few of them an instruction uses.
#[test]
fn every_register_name_reports_its_own_width() {
    for (width, group) in [
        (16usize, XMM_NAMES.as_slice()),
        (32, YMM_NAMES.as_slice()),
        (8, MASK_NAMES.as_slice()),
        (8, QWORD_NAMES.as_slice()),
        (4, DWORD_NAMES.as_slice()),
        (2, WORD_NAMES.as_slice()),
        (2, SEGMENT_NAMES.as_slice()),
        (1, BYTE_NAMES.as_slice()),
    ] {
        for name in group {
            assert_eq!(name.size(), width, "{name:?}");
        }
    }
}

/// A width of zero or one for everything is what the sweep's two survivors
/// did, and the group table above already refuses it. This says so directly,
/// so the property does not depend on reading the table.
#[test]
fn the_widths_are_not_all_the_same_number() {
    let mut widths: Vec<usize> = ALL.iter().map(|r| r.size()).collect();
    widths.sort_unstable();
    widths.dedup();
    assert_eq!(widths, vec![1, 2, 4, 8, 16, 32]);
}

/// `parent_64` over every name: the sixteen families map to their 64-bit
/// register, `RIP` and `RFLAGS` map to themselves, and everything else is
/// `None`.
#[test]
fn every_name_reports_the_storage_it_is_part_of() {
    let mut in_a_family: Vec<R> = Vec::new();
    for (parent, members) in FAMILIES {
        for member in *members {
            assert!(
                !in_a_family.contains(member),
                "{member:?} is in two families"
            );
            in_a_family.push(*member);
            assert_eq!(
                member.parent_64(),
                Some(*parent),
                "{member:?} belongs to {parent:?}"
            );
        }
    }
    for name in &ALL {
        if !in_a_family.contains(name) {
            assert_eq!(
                name.parent_64(),
                None,
                "{name:?} is not a slice of any 64-bit register"
            );
        }
    }
    assert_eq!(
        in_a_family.len(),
        70,
        "68 general-purpose names plus RIP and RFLAGS, which map to themselves"
    );
}

/// The question `parent_64` exists to answer, asked the way a consumer asks
/// it: do these two operands touch the same storage?
///
/// `AH` and `AL` are different variants and the same byte pair of `RAX`; `AX`
/// and `BX` are the same width and different storage. A `None` from a deleted
/// arm answers "not the same storage" for both, which is the wrong answer in
/// the direction that loses an aliasing hazard.
#[test]
fn two_names_over_the_same_storage_agree_and_two_over_different_storage_do_not() {
    for (parent, members) in FAMILIES {
        for member in *members {
            for other in *members {
                assert_eq!(
                    member.parent_64(),
                    other.parent_64(),
                    "{member:?} and {other:?} are both {parent:?}"
                );
                assert!(member.parent_64().is_some());
            }
        }
    }
    for (i, (_, members)) in FAMILIES.iter().enumerate() {
        for (_, others) in &FAMILIES[i + 1..] {
            assert_ne!(
                members[0].parent_64(),
                others[0].parent_64(),
                "{:?} and {:?} are different storage",
                members[0],
                others[0]
            );
        }
    }
}

/// The `Display` rendering, which is what a consumer prints when a run goes
/// wrong and is therefore the last thing that should quietly render nothing.
///
/// It maps names to `regs[]` slots for a third time — after `try_write_reg`
/// and `try_read_reg` — so the values are seeded distinctly and each is looked
/// for beside its own name.
#[test]
fn the_display_rendering_names_every_register_and_its_value() {
    let mut cpu = CpuState::new();
    let names = [
        "RAX", "RBX", "RCX", "RDX", "RSI", "RDI", "RBP", "RSP", "R8", "R9", "R10", "R11", "R12",
        "R13", "R14", "R15",
    ];
    let order = [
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
    for (i, reg) in order.iter().enumerate() {
        cpu.write_reg(*reg, 0x1000_0000_0000_0000 + i as u64);
    }
    cpu.write_reg(R::RIP, 0x0000_7FF6_1234_5678);

    let rendered = format!("{cpu}");
    for (i, name) in names.iter().enumerate() {
        let label = format!("{name}:");
        let value = format!("{:#018x}", 0x1000_0000_0000_0000u64 + i as u64);
        let found = rendered
            .lines()
            .any(|line| line.contains(&label) && line.contains(&value));
        assert!(
            found,
            "no line carries `{label}` beside `{value}`:
{rendered}"
        );
    }
    assert!(
        rendered.contains("RIP: 0x00007ff612345678"),
        "the rendering does not carry RIP:
{rendered}"
    );
    assert!(
        rendered.contains("RFLAGS:"),
        "no RFLAGS line:
{rendered}"
    );
}
