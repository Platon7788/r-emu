//! X86-NOCF-D2a (the decision revision `x86_recall_nocf.rs`, `nocf_reg_bound`):
//! a compiler switch whose table entry is loaded into a register and jumped
//! through, with the index range check found before the load. The shape,
//! from clang-cl `/Od` with the index spilled to the stack and reloaded:
//!
//! ```text
//! cmp/sub idx,N ; ja/jae default ; [mov idx,[spill]] ; mov r32,[idx*4+T] ; jmp r32
//! ```
//!
//! The entry count is `N + 1` after `ja` (the fall-through has `idx <= N`)
//! and `N` after `jae`. [`guard`] reads that shape from the image bytes
//! alone: it decodes outside the decode cache and charges nothing, as the
//! revision's reader does. The caller then holds the count to the table's
//! own relocated code-pointer run, through the slot cache, so a count that
//! is not the run is no bound.
//!
//! X86-BOUNDS-a (Codex review of D2/D2a, finding 2): a failed search decodes
//! up to 819 instructions at one site (39 windows of 2 to 40 bytes), so each
//! decode ticks the caller's stride, as the engine's other decode loops do,
//! and a cancel is seen within one stride of decodes.
use super::{Decoder, DecoderOptions, FlowControl, Instruction, Mnemonic, OpKind, Register, Sites};
use crate::cancel::Stride;
use crate::pe_image::PeImage;
use crate::pe_seh_x86::pointer;
use std::collections::BTreeSet;

/// The registers of a ModRM `reg` or SIB `index` field, in encoding order.
const REGISTERS: [Register; 8] = [
    Register::EAX,
    Register::ECX,
    Register::EDX,
    Register::EBX,
    Register::ESP,
    Register::EBP,
    Register::ESI,
    Register::EDI,
];

/// A register switch whose range check gave an entry count, before the
/// count is held to the table's run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Guard {
    /// The relocated displacement of the `mov r32,[idx*4+T]` load.
    pub site: u32,
    /// The table the displacement names.
    pub table: u32,
    /// The entry count the range check proves, 1 to `limit`.
    pub bound: usize,
}

/// One instruction at `at`, decoded from the image bytes alone, or `None`
/// outside code or for an invalid encoding.
fn decode(image: &PeImage, at: u32) -> Option<Instruction> {
    if !image.is_code_rva(at) {
        return None;
    }
    let end = (at as usize).saturating_add(15).min(image.image().len());
    let bytes = image.image().get(at as usize..end)?;
    let mut decoder = Decoder::with_ip(
        32,
        &bytes,
        image.base().saturating_add(u64::from(at)),
        DecoderOptions::NONE,
    );
    let i = decoder.decode();
    (!i.is_invalid()).then_some(i)
}

/// The register switch `jmp r32` at `jmp_at` and the entry count its range
/// check proves, at most `limit`; `Ok(None)` when any part of the shape is
/// missing. A pure function of the image and its relocation sites. `stride`
/// is ticked once per decode; `Err` when it saw a cancel, and the search
/// decodes nothing after that.
pub(super) fn guard(
    image: &PeImage,
    reloc: &Sites,
    jmp_at: u32,
    limit: usize,
    stride: &mut Stride<'_, '_>,
) -> Result<Option<Guard>, ()> {
    let mut cancelled = false;
    let found = search(image, reloc, jmp_at, limit, &mut |at| {
        if cancelled || stride.tick() {
            cancelled = true;
            return None;
        }
        decode(image, at)
    });
    if cancelled { Err(()) } else { Ok(found) }
}

/// [`guard`] with every decode made through `decode`, which answers `None`
/// once a cancel was seen.
fn search(
    image: &PeImage,
    reloc: &Sites,
    jmp_at: u32,
    limit: usize,
    decode: &mut impl FnMut(u32) -> Option<Instruction>,
) -> Option<Guard> {
    let jmp = decode(jmp_at)?;
    if jmp.mnemonic() != Mnemonic::Jmp || jmp.op0_kind() != OpKind::Register {
        return None;
    }
    let load_at = jmp_at.checked_sub(7)?;
    let op = image.image().read_array::<3>(load_at as usize)?;
    let sib = op[2];
    // mov r32,[index*4 + disp32] (8B, ModRM mod 0 rm 4, SIB scale 4 base 5),
    // loading the register the jump goes through, its displacement relocated.
    if op[0] != 0x8b
        || op[1] & 0xc7 != 0x04
        || sib >> 6 != 2
        || sib & 7 != 5
        || (sib >> 3) & 7 == 4
        || REGISTERS[usize::from((op[1] >> 3) & 7)] != jmp.op0_register()
        || !reloc.contains(&(load_at + 3))
    {
        return None;
    }
    let idx = usize::from((sib >> 3) & 7);
    let site = load_at + 3;
    let table = pointer(image, site)?;
    let read = |at: u32, n: usize| image.image().get(at as usize..at as usize + n);
    // `mov idx, r/m32` (8B, a memory operand) ending exactly at `end`, its
    // length taken from its own ModRM, SIB and displacement.
    let reload_start = |end: u32| -> Option<u32> {
        for first in 2..=7u32 {
            let Some(at) = end.checked_sub(first) else {
                continue;
            };
            let Some(b) = read(at, first as usize) else {
                continue;
            };
            if b[0] != 0x8b {
                continue;
            }
            let modrm = b[1];
            if usize::from((modrm >> 3) & 7) != idx || modrm >> 6 == 3 {
                continue;
            }
            let (mode, rm) = (modrm >> 6, modrm & 7);
            let mut len = 2u32;
            if rm == 4 {
                len += 1;
            }
            let sib_base = if rm == 4 {
                b.get(2).map(|v| v & 7)
            } else {
                None
            };
            len += match mode {
                0 if rm == 5 || sib_base == Some(5) => 4,
                1 => 1,
                2 => 4,
                _ => 0,
            };
            if len == first {
                return Some(at);
            }
        }
        None
    };
    // The guard ends at the reload when the index was spilled, else at the
    // load. With a reload, the index is what a store to the reloaded slot
    // wrote: the slot's (base, index, scale, displacement) finds the store.
    let mut guard_end = load_at;
    let mut spill: Option<(Register, Register, u32, i64)> = None;
    if let Some(reload_at) = reload_start(load_at)
        && let Some(reload) = decode(reload_at)
        && reload.op1_kind() == OpKind::Memory
    {
        guard_end = reload_at;
        spill = Some((
            reload.memory_base(),
            reload.memory_index(),
            reload.memory_index_scale(),
            reload.memory_displacement64() as i64,
        ));
    }
    // ja/jae ending at the guard: 77 rel8 / 0F 87 rel32 (ja), 73 rel8 /
    // 0F 83 rel32 (jae).
    let two = guard_end.checked_sub(2).and_then(|a| read(a, 2));
    let six = guard_end.checked_sub(6).and_then(|a| read(a, 6));
    let (ja_len, plus_one) = match (two.as_deref(), six.as_deref()) {
        (Some([0x77, _]), _) => (2u32, true),
        (Some([0x73, _]), _) => (2, false),
        (_, Some([0x0f, 0x87, ..])) => (6, true),
        (_, Some([0x0f, 0x83, ..])) => (6, false),
        _ => return None,
    };
    let cmp_end = guard_end - ja_len;
    let idx_reg = REGISTERS[idx];
    // Read a straight-line window ending at the guard forward: the registers
    // holding the index value start as the index register (or, with a spill,
    // as what the store wrote), a register copy carries the value, any other
    // register write but a load from memory clobbers it, and the last
    // `cmp/sub` of an index-holding register with an immediate is the check.
    // With a spill, the store must be in the window.
    let dataflow = |window: &[Instruction]| -> Option<u64> {
        let mut equiv: BTreeSet<Register> = BTreeSet::from([idx_reg]);
        let mut seeded = spill.is_none();
        let mut n: Option<u64> = None;
        for i in window {
            if let Some((b, x, scale, d)) = spill
                && i.mnemonic() == Mnemonic::Mov
                && i.op0_kind() == OpKind::Memory
                && i.op1_kind() == OpKind::Register
                && i.memory_base() == b
                && i.memory_index() == x
                && i.memory_index_scale() == scale
                && i.memory_displacement64() as i64 == d
            {
                equiv = BTreeSet::from([i.op1_register()]);
                seeded = true;
                continue;
            }
            match i.mnemonic() {
                Mnemonic::Cmp | Mnemonic::Sub
                    if i.op0_kind() == OpKind::Register
                        && equiv.contains(&i.op0_register())
                        && matches!(
                            i.op1_kind(),
                            OpKind::Immediate8 | OpKind::Immediate8to32 | OpKind::Immediate32
                        ) =>
                {
                    n = Some(u64::from(i.immediate32()));
                }
                Mnemonic::Mov
                    if i.op0_kind() == OpKind::Register && i.op1_kind() == OpKind::Register =>
                {
                    if equiv.contains(&i.op1_register()) {
                        equiv.insert(i.op0_register());
                    } else {
                        equiv.remove(&i.op0_register());
                    }
                }
                Mnemonic::Mov | Mnemonic::Movzx | Mnemonic::Movsx
                    if i.op0_kind() == OpKind::Register && i.op1_kind() == OpKind::Memory => {}
                _ if i.op0_kind() == OpKind::Register => {
                    equiv.remove(&i.op0_register());
                }
                _ => {}
            }
        }
        if seeded { n } else { None }
    };
    // Every window that tiles exactly onto the compare's end with
    // straight-line instructions, longest first: the first that gives a
    // check is the one.
    let mut n: Option<u64> = None;
    let mut window: Vec<Instruction> = Vec::new();
    for back in (2..=40u32).rev() {
        let Some(start) = cmp_end.checked_sub(back) else {
            continue;
        };
        window.clear();
        let mut at = start;
        let mut tiles = true;
        while at < cmp_end {
            let Some(i) = decode(at) else {
                tiles = false;
                break;
            };
            if i.flow_control() != FlowControl::Next {
                tiles = false;
                break;
            }
            let next = at + i.len() as u32;
            if next > cmp_end {
                tiles = false;
                break;
            }
            window.push(i);
            at = next;
        }
        if tiles
            && at == cmp_end
            && let Some(v) = dataflow(&window)
        {
            n = Some(v);
            break;
        }
    }
    let n = n?;
    let bound = usize::try_from(if plus_one { n + 1 } else { n }).ok()?;
    (bound != 0 && bound <= limit).then_some(Guard { site, table, bound })
}
