//! A table-driven decoder for the common unprefixed IA-32 instructions, in
//! front of iced. It answers only the opcodes below, in 32-bit mode, without
//! any prefix byte; every other window (a prefix, another opcode, a form an
//! opcode refuses, or a window shorter than the instruction) returns `None`
//! and iced decodes it. Its answers are pinned field by field against iced's
//! (`Facts::from_raw`) over every listed opcode with every ModRM, SIB and
//! displacement and immediate pattern, by the exhaustive test below, and the
//! validation builds still compare every cached fact with a fresh iced
//! decode.
use super::cache::Parts;
use iced_x86::{FlowControl, Mnemonic};

/// How an opcode's first operand is formed.
#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg_attr(test, derive(Debug))]
enum Op0 {
    /// The ModRM r/m operand.
    E,
    /// The ModRM reg operand.
    G,
    /// A register in the opcode's low three bits.
    Low,
    /// EAX (or AL for a byte operation) itself.
    Acc,
    /// No register or memory operand first: an immediate, a branch, none.
    Other,
}

/// One opcode's shape.
#[derive(Clone, Copy)]
#[cfg_attr(test, derive(PartialEq, Debug))]
struct Shape {
    modrm: bool,
    /// Immediate bytes after ModRM, SIB and displacement.
    imm: u8,
    /// Relative branch bytes (1 or 4); 0 for none.
    rel: u8,
    op0: Op0,
    /// A 32-bit operation; a byte operation never names EAX.
    wide: bool,
    mnemonic: Mnemonic,
    flow: FlowControl,
    /// A memory-only form: register ModRM is refused (left to iced).
    memory_only: bool,
}
const fn shape(modrm: bool, imm: u8, op0: Op0, wide: bool) -> Shape {
    Shape {
        modrm,
        imm,
        rel: 0,
        op0,
        wide,
        mnemonic: Mnemonic::INVALID,
        flow: FlowControl::Next,
        memory_only: false,
    }
}
const fn branch(rel: u8, mnemonic: Mnemonic, flow: FlowControl) -> Shape {
    Shape {
        modrm: false,
        imm: 0,
        rel,
        op0: Op0::Other,
        wide: true,
        mnemonic,
        flow,
        memory_only: false,
    }
}
const fn named(s: Shape, mnemonic: Mnemonic) -> Shape {
    Shape { mnemonic, ..s }
}

/// The one-byte opcodes answered here, with the ModRM reg values a group
/// opcode accepts (`None`: any). A `const fn`: `SHAPES` is its answers.
const fn one_byte(op: u8, reg: Option<u8>) -> Option<Shape> {
    use Op0::*;
    Some(match op {
        // ALU r/m, reg and AL/EAX, imm: add, or, adc, sbb, and, sub, xor, cmp.
        0x00..=0x3f if op & 7 < 6 => match op & 7 {
            0 => shape(true, 0, E, false),
            1 => shape(true, 0, E, true),
            2 => shape(true, 0, G, false),
            3 => shape(true, 0, G, true),
            4 => shape(false, 1, Acc, false),
            _ => shape(false, 4, Acc, true),
        },
        0x40..=0x5f => {
            let s = shape(false, 0, Low, true);
            if matches!(op, 0x50..=0x57) {
                named(s, Mnemonic::Push)
            } else {
                s
            }
        }
        0x68 => named(shape(false, 4, Other, true), Mnemonic::Push),
        0x6a => named(shape(false, 1, Other, true), Mnemonic::Push),
        0x69 => shape(true, 4, G, true),
        0x6b => shape(true, 1, G, true),
        0x70..=0x7f => branch(1, Mnemonic::INVALID, FlowControl::ConditionalBranch),
        0x80 => shape(true, 1, E, false),
        0x81 => shape(true, 4, E, true),
        0x83 => shape(true, 1, E, true),
        0x84 | 0x86 => shape(true, 0, E, false),
        0x85 | 0x87 => shape(true, 0, E, true),
        0x88 => named(shape(true, 0, E, false), Mnemonic::Mov),
        0x89 => named(shape(true, 0, E, true), Mnemonic::Mov),
        0x8a => named(shape(true, 0, G, false), Mnemonic::Mov),
        0x8b => named(shape(true, 0, G, true), Mnemonic::Mov),
        0x8d => Shape {
            memory_only: true,
            ..shape(true, 0, G, true)
        },
        0x8f if matches!(reg, Some(0)) => shape(true, 0, E, true),
        0x90 => shape(false, 0, Other, true),
        0x98 | 0x99 => shape(false, 0, Other, true),
        0xa8 => shape(false, 1, Acc, false),
        0xa9 => shape(false, 4, Acc, true),
        0xb0..=0xb7 => named(shape(false, 1, Low, false), Mnemonic::Mov),
        0xb8..=0xbf => named(shape(false, 4, Low, true), Mnemonic::Mov),
        0xc0 => shape(true, 1, E, false),
        0xc1 => shape(true, 1, E, true),
        0xc2 => Shape {
            flow: FlowControl::Return,
            ..shape(false, 2, Other, true)
        },
        0xc3 => Shape {
            flow: FlowControl::Return,
            ..shape(false, 0, Other, true)
        },
        0xc6 if matches!(reg, Some(0)) => named(shape(true, 1, E, false), Mnemonic::Mov),
        0xc7 if matches!(reg, Some(0)) => named(shape(true, 4, E, true), Mnemonic::Mov),
        0xc9 => shape(false, 0, Other, true),
        0xcc => Shape {
            flow: FlowControl::Interrupt,
            ..shape(false, 0, Other, true)
        },
        0xcd => Shape {
            flow: FlowControl::Interrupt,
            ..shape(false, 1, Other, true)
        },
        0xd0 | 0xd2 => shape(true, 0, E, false),
        0xd1 | 0xd3 => shape(true, 0, E, true),
        0xe8 => branch(4, Mnemonic::Call, FlowControl::Call),
        0xe9 => branch(4, Mnemonic::Jmp, FlowControl::UnconditionalBranch),
        0xeb => branch(1, Mnemonic::Jmp, FlowControl::UnconditionalBranch),
        0xf4 => named(shape(false, 0, Other, true), Mnemonic::Hlt),
        0xf6 if matches!(reg, Some(0 | 1)) => shape(true, 1, E, false),
        0xf6 if reg.is_some() => shape(true, 0, E, false),
        0xf7 if matches!(reg, Some(0 | 1)) => shape(true, 4, E, true),
        0xf7 if reg.is_some() => shape(true, 0, E, true),
        0xfe if matches!(reg, Some(0 | 1)) => shape(true, 0, E, false),
        0xff => match reg {
            Some(0 | 1) => shape(true, 0, E, true),
            Some(2) => Shape {
                flow: FlowControl::IndirectCall,
                ..named(shape(true, 0, E, true), Mnemonic::Call)
            },
            Some(4) => Shape {
                flow: FlowControl::IndirectBranch,
                ..named(shape(true, 0, E, true), Mnemonic::Jmp)
            },
            Some(6) => named(shape(true, 0, E, true), Mnemonic::Push),
            _ => return None,
        },
        _ => return None,
    })
}

/// The 0F-prefixed opcodes answered here.
const fn two_byte(op: u8, reg: Option<u8>) -> Option<Shape> {
    use Op0::*;
    Some(match op {
        0x1f if matches!(reg, Some(0)) => shape(true, 0, E, true),
        0x40..=0x4f => shape(true, 0, G, true),
        0x80..=0x8f => branch(4, Mnemonic::INVALID, FlowControl::ConditionalBranch),
        0x90..=0x9f => shape(true, 0, E, false),
        0xaf => shape(true, 0, G, true),
        0xb6 | 0xbe | 0xb7 | 0xbf => shape(true, 0, G, true),
        _ => return None,
    })
}

/// Whether the opcode needs its ModRM reg field to choose a shape.
const fn grouped(two: bool, op: u8) -> bool {
    !two && matches!(op, 0x8f | 0xc6 | 0xc7 | 0xf6 | 0xf7 | 0xfe | 0xff) || two && op == 0x1f
}

/// The shape of opcode `index` (`0x100` set for a 0F opcode) and, for a
/// grouped one, ModRM reg `reg`: exactly `one_byte`'s or `two_byte`'s answer.
const fn shape_of(index: usize, reg: Option<u8>) -> Option<Shape> {
    let op = (index & 0xff) as u8;
    if index & 0x100 != 0 {
        two_byte(op, reg)
    } else {
        one_byte(op, reg)
    }
}
/// The grouped opcodes: 7 one-byte and 0F 1F.
const GROUPS: usize = 8;
/// S3-V lever 3: the shapes `parts` reads, computed from `one_byte` and
/// `two_byte` when the crate is built, so a decode reads two table rows
/// rather than walking a match: per opcode index, its group's number plus
/// one (0 for an ungrouped opcode); per ungrouped opcode, its shape; per
/// group, its shape for each ModRM reg.
struct Tables {
    group: [u8; 512],
    shapes: [Option<Shape>; 512],
    grouped: [[Option<Shape>; 8]; GROUPS],
}
static TABLES: Tables = {
    let mut t = Tables {
        group: [0; 512],
        shapes: [None; 512],
        grouped: [[None; 8]; GROUPS],
    };
    let mut groups = 0;
    let mut index = 0;
    while index < 512 {
        if grouped(index & 0x100 != 0, (index & 0xff) as u8) {
            let mut reg = 0;
            while reg < 8 {
                t.grouped[groups][reg] = shape_of(index, Some(reg as u8));
                reg += 1;
            }
            groups += 1;
            t.group[index] = groups as u8;
        } else {
            t.shapes[index] = shape_of(index, None);
        }
        index += 1;
    }
    assert!(groups == GROUPS);
    t
};

/// The parts of the unprefixed instruction at the start of `bytes`, which
/// is the whole decode window, at virtual address `ip`; `None` leaves the
/// window to iced.
pub(super) fn parts(bytes: &[u8], ip: u64) -> Option<Parts> {
    let &first = bytes.first()?;
    let (two, op, mut at) = if first == 0x0f {
        (true, *bytes.get(1)?, 2usize)
    } else {
        (false, first, 1usize)
    };
    let index = usize::from(two) << 8 | usize::from(op);
    let shape = match TABLES.group[index] {
        0 => TABLES.shapes[index]?,
        group => {
            let reg = (bytes.get(at)? >> 3) & 7;
            TABLES.grouped[usize::from(group - 1)][usize::from(reg)]?
        }
    };
    let mut p = Parts {
        len: 0,
        flow: shape.flow,
        mnemonic: shape.mnemonic,
        near: None,
        op0_memory: false,
        op0_eax: false,
        base: false,
        index: false,
        scale: 0,
        displacement: 0,
        displacement_at: (0, 0),
        immediate: (0, 0),
    };
    if shape.modrm {
        let modrm = *bytes.get(at)?;
        at += 1;
        let (mode, reg, rm) = (modrm >> 6, (modrm >> 3) & 7, modrm & 7);
        if mode == 3 {
            if shape.memory_only {
                return None;
            }
            p.op0_eax = shape.wide
                && match shape.op0 {
                    Op0::E => rm == 0,
                    Op0::G => reg == 0,
                    _ => false,
                };
        } else {
            p.op0_memory = shape.op0 == Op0::E;
            p.op0_eax = shape.wide && shape.op0 == Op0::G && reg == 0;
            let mut size = match mode {
                1 => 1,
                2 => 4,
                _ => 0,
            };
            p.base = true;
            if rm == 4 {
                let sib = *bytes.get(at)?;
                at += 1;
                p.scale = sib >> 6;
                p.index = (sib >> 3) & 7 != 4;
                if sib & 7 == 5 && mode == 0 {
                    p.base = false;
                    size = 4;
                }
            } else if rm == 5 && mode == 0 {
                p.base = false;
                size = 4;
            }
            if size != 0 {
                let displacement = bytes.get(at..at + size)?;
                p.displacement = if size == 1 {
                    u64::from(displacement[0] as i8 as u32)
                } else {
                    u64::from(u32::from_le_bytes(displacement.try_into().ok()?))
                };
                p.displacement_at = (at as u8, size as u8);
                at += size;
            }
        }
    } else {
        p.op0_eax = shape.wide
            && match shape.op0 {
                Op0::Acc => true,
                Op0::Low => op & 7 == 0,
                _ => false,
            };
    }
    if shape.imm != 0 {
        bytes.get(at..at + usize::from(shape.imm))?;
        p.immediate = (at as u8, shape.imm);
        at += usize::from(shape.imm);
    }
    if shape.rel != 0 {
        let rel = bytes.get(at..at + usize::from(shape.rel))?;
        let rel = if shape.rel == 1 {
            i64::from(rel[0] as i8)
        } else {
            i64::from(i32::from_le_bytes(rel.try_into().ok()?))
        };
        p.immediate = (at as u8, shape.rel);
        at += usize::from(shape.rel);
        let next = ip.wrapping_add(at as u64);
        let target = u64::from(next.wrapping_add(rel as u64) as u32);
        p.near = Some(target);
        // iced keeps a near branch's target in the displacement field too.
        p.displacement = target;
    }
    p.len = at as u8;
    Some(p)
}

#[cfg(test)]
mod tests {
    use super::super::cache::Facts;
    use super::*;
    use iced_x86::{Decoder, DecoderOptions};

    fn iced(window: &[u8], ip: u64, base: u64) -> Facts {
        let mut d = Decoder::with_ip(32, window, ip, DecoderOptions::NONE);
        let i = d.decode();
        if i.is_invalid() {
            Facts::invalid()
        } else {
            Facts::from_raw(i, d.get_constant_offsets(&i), base)
        }
    }

    /// Review finding 6: every raw field the fast decoder reports, against
    /// iced's own fields rather than through `Facts`, which drops a field
    /// whose RVA falls outside the image (a displacement or target below
    /// the base, or past 4 GiB).
    fn raw(p: &Parts, window: &[u8], ip: u64) {
        use iced_x86::{OpKind, Register};
        let mut d = Decoder::with_ip(32, window, ip, DecoderOptions::NONE);
        let i = d.decode();
        assert!(
            !i.is_invalid(),
            "{window:02x?}: fast answered an invalid window"
        );
        let o = d.get_constant_offsets(&i);
        let at = format!("{window:02x?} at {ip:#x}");
        assert_eq!(usize::from(p.len), i.len(), "len {at}");
        assert_eq!(p.flow, i.flow_control(), "flow {at}");
        let near = matches!(i.op0_kind(), OpKind::NearBranch16 | OpKind::NearBranch32);
        assert_eq!(p.near, near.then(|| i.near_branch_target()), "near {at}");
        assert_eq!(
            p.displacement,
            i.memory_displacement64(),
            "displacement {at}"
        );
        assert_eq!(
            (
                usize::from(p.displacement_at.0),
                usize::from(p.displacement_at.1)
            ),
            (o.displacement_offset(), o.displacement_size()),
            "displacement offset {at}"
        );
        assert_eq!(
            (usize::from(p.immediate.0), usize::from(p.immediate.1)),
            (o.immediate_offset(), o.immediate_size()),
            "immediate offset {at}"
        );
        assert_eq!(p.op0_memory, i.op0_kind() == OpKind::Memory, "op0 {at}");
        assert_eq!(p.op0_eax, i.op0_register() == Register::EAX, "eax {at}");
        assert_eq!(p.base, i.memory_base() != Register::None, "base {at}");
        assert_eq!(p.index, i.memory_index() != Register::None, "index {at}");
        if p.index {
            assert_eq!(1u32 << p.scale, i.memory_index_scale(), "scale {at}");
        }
        if p.mnemonic != Mnemonic::INVALID {
            assert_eq!(p.mnemonic, i.mnemonic(), "mnemonic {at}");
        } else {
            assert!(
                !matches!(
                    i.mnemonic(),
                    Mnemonic::Jmp | Mnemonic::Push | Mnemonic::Mov | Mnemonic::Hlt
                ),
                "unnamed mnemonic {at}"
            );
        }
    }

    /// S3-V lever 3: the tables answer what the functions answer, for every
    /// opcode, the grouped ones for every ModRM reg, and only the grouped
    /// ones read a reg.
    #[test]
    fn the_shape_tables_are_the_functions_answers() {
        let mut groups = 0;
        for index in 0..512usize {
            let (two, op) = (index & 0x100 != 0, (index & 0xff) as u8);
            let function = |reg| {
                if two {
                    two_byte(op, reg)
                } else {
                    one_byte(op, reg)
                }
            };
            assert_eq!(TABLES.group[index] != 0, grouped(two, op), "{index:#x}");
            if TABLES.group[index] == 0 {
                assert_eq!(TABLES.shapes[index], function(None), "{index:#x}");
            } else {
                groups += 1;
                for reg in 0..8u8 {
                    assert_eq!(
                        TABLES.grouped[usize::from(TABLES.group[index] - 1)][usize::from(reg)],
                        function(Some(reg)),
                        "{index:#x} reg {reg}"
                    );
                }
            }
        }
        assert_eq!(groups, GROUPS);
    }

    /// Every opcode the fast decoder answers, with every ModRM byte, every
    /// SIB byte where one follows, and displacement and immediate bytes
    /// drawn from patterns that cover sign, zero and the top bit; at two
    /// addresses, one where a backward branch falls below the image base.
    /// Each answer equals iced's, field by field; a refusal is allowed.
    #[test]
    fn every_fast_opcode_matches_iced_field_by_field() {
        let base = 0x40_0000u64;
        let tails: [[u8; 8]; 5] = [
            [0; 8],
            [0xff; 8],
            [0x80, 0, 0, 0x80, 0x7f, 0xff, 0x12, 0x34],
            [0x7f, 0xff, 0xff, 0x7f, 0x01, 0x80, 0xfe, 0x00],
            [0x10, 0x20, 0x40, 0x00, 0x00, 0x40, 0x00, 0x00],
        ];
        let mut answered = 0u64;
        let mut opcodes = 0;
        let mut check = |bytes: &[u8], ip: u64| {
            if let Some(p) = parts(bytes, ip) {
                answered += 1;
                assert_eq!(
                    Facts::from_parts(&p, base),
                    iced(bytes, ip, base),
                    "{bytes:02x?} at {ip:#x}"
                );
                raw(&p, bytes, ip);
            }
        };
        for two in [false, true] {
            for op in 0..=255u8 {
                let known = if two {
                    (0..8).any(|reg| two_byte(op, Some(reg)).is_some())
                        || two_byte(op, None).is_some()
                } else {
                    (0..8).any(|reg| one_byte(op, Some(reg)).is_some())
                        || one_byte(op, None).is_some()
                };
                if !known {
                    continue;
                }
                opcodes += 1;
                let opcode: Vec<u8> = if two { vec![0x0f, op] } else { vec![op] };
                for modrm in 0..=255u8 {
                    // A SIB byte follows a memory ModRM whose r/m is 100:
                    // every SIB byte, with two tails each.
                    let sib = modrm >> 6 != 3 && modrm & 7 == 4;
                    let sibs: Vec<Option<u8>> = if sib {
                        (0..=255u8).map(Some).collect()
                    } else {
                        vec![None]
                    };
                    for sib_byte in sibs {
                        let count = if sib { 2 } else { tails.len() };
                        for tail in &tails[..count] {
                            let mut window = opcode.clone();
                            window.push(modrm);
                            window.extend(sib_byte);
                            window.extend_from_slice(tail);
                            window.truncate(15);
                            check(&window, base + 0x10);
                            if !sib {
                                // A backward branch below the base, a
                                // forward one past 4 GiB (iced wraps it to
                                // 32 bits), and windows cut short of the
                                // instruction.
                                check(&window, base + 0x7fff_0000);
                                check(&window, 0xffff_fff8);
                                for cut in 1..window.len().min(8) {
                                    check(&window[..cut], base + 0x10);
                                }
                            } else if matches!(
                                sib_byte,
                                Some(0x05 | 0x24 | 0x25 | 0x65 | 0x85 | 0xe5)
                            ) && tail == &tails[1]
                            {
                                // Truncated SIB windows: cut inside the SIB
                                // byte's displacement, or before the SIB.
                                for cut in 1..window.len().min(10) {
                                    check(&window[..cut], base + 0x10);
                                }
                            }
                        }
                    }
                }
            }
        }
        assert!(opcodes > 150, "fast opcodes {opcodes}");
        assert!(answered > 1_000_000, "answered windows {answered}");
    }
}
