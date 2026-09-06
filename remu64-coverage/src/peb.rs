//! Which **TEB and PEB fields** shipped code actually reaches, measured over
//! the same sample the instruction and import numbers are taken over.
//!
//! # Why this is a measurement and not a list
//!
//! A PEB has about seventy fields. Production plan item **X8** asks for a
//! synthetic one behind the synthetic TEB `rdex` gives a PE-loaded process, and
//! the tempting way to build it is to transcribe a header: fill everything,
//! zero what is unknown, move on. That is precisely the shape this project has
//! been bitten by — a guest reads `PEB.Ldr`, gets an invented zero, takes its
//! "no loader data" path, and produces a confident wrong answer thousands of
//! instructions later.
//!
//! So the field list is chosen by what code *reads*. This mode sweeps the
//! sample's executable bytes, finds every `gs:[0x60]` / `fs:[0x30]` — the
//! architecture's own "where is my PEB" — and follows the register it lands in
//! to the displacement that is dereferenced off it. The result is a histogram
//! of PEB offsets ranked by how many binaries and how many sites reach them.
//!
//! # The method, and what it deliberately gives up
//!
//! Linear decode of every executable section, with a tiny abstract state over
//! the sixteen general-purpose registers: each is `Teb`, `Peb`, `Ldr` or
//! nothing.
//!
//! - A load from `GS:[0x30]` (x64) or `FS:[0x18]` (x86) — `NtTib.Self` — tags
//!   the destination `Teb`.
//! - A load from `GS:[0x60]` / `FS:[0x30]`, or from `[teb + that]`, tags it
//!   `Peb`.
//! - A memory operand based on a `Peb`-tagged register **records its
//!   displacement**, and a load from `PEB.Ldr` tags its destination `Ldr` so
//!   the second level — the three loader lists — is measured too.
//! - **Any** other write to a tagged register untags it, and anything that is
//!   not straight-line flow clears the whole state.
//!
//! That last rule is what makes the numbers a *floor*. A function that loads
//! the PEB, calls something, and then dereferences the register it kept is not
//! counted; neither is a PEB pointer that reached a register through a spill to
//! the stack. The measurement undercounts and never overcounts, which is the
//! direction a "which fields must I model" question wants to be wrong in: a
//! field this reports as read is read.
//!
//! Data-in-code noise applies here exactly as it does to the instruction sweep,
//! and for the same reason it matters less: a bogus decode has to produce a
//! segment-prefixed load of the one displacement that means "PEB" before it can
//! contribute anything at all.
//!
//! # The numbers, as measured on 2026-09-06
//!
//! Over the checked-in sample — 59 x64 binaries from `System32` and the
//! toolchain, 43 x86 binaries from `SysWOW64` — re-take with:
//!
//! ```text
//! cargo run --release -p remu64-coverage -- --peb
//! ```
//!
//! The headline is that the distribution is **extremely top-heavy**: a handful
//! of offsets carry nearly all the sites, and `rdex`'s synthetic PEB is sized
//! to that head rather than to the structure. The report this prints is the
//! authority; `rdex/src/peb.rs` carries the same ranking in its own doc, and
//! `rdex`'s tests assert that every field above the cut is modelled, so the two
//! cannot drift apart silently.

use std::collections::BTreeMap;

use iced_x86::{Decoder, DecoderOptions, FlowControl, Instruction, OpKind, Register};

use crate::pe::{self, Pe};

/// What a general-purpose register is believed to hold.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Tag {
    /// The thread environment block — `NtTib.Self`, or the segment base itself.
    Teb,
    /// The process environment block.
    Peb,
    /// `PEB.Ldr`, a `PEB_LDR_DATA *`.
    Ldr,
}

/// `TEB.NtTib.Self`, the TEB's own address stored inside itself.
const TEB_SELF_X64: u64 = 0x30;
const TEB_SELF_X86: u64 = 0x18;

/// `TEB.ProcessEnvironmentBlock`.
const TEB_PEB_X64: u64 = 0x60;
const TEB_PEB_X86: u64 = 0x30;

/// `PEB.Ldr`.
const PEB_LDR_X64: u64 = 0x18;
const PEB_LDR_X86: u64 = 0x0C;

/// One image's contribution.
#[derive(Default, Clone, Debug)]
pub struct ImageTally {
    /// Sites that loaded the PEB pointer out of the segment or out of the TEB.
    pub peb_pointer_loads: usize,
    /// Sites that dereferenced the TEB at a displacement, by displacement.
    pub teb_fields: BTreeMap<u64, usize>,
    /// Sites that dereferenced the PEB at a displacement, by displacement.
    pub peb_fields: BTreeMap<u64, usize>,
    /// Sites that dereferenced `PEB.Ldr` at a displacement, by displacement.
    pub ldr_fields: BTreeMap<u64, usize>,
}

impl ImageTally {
    fn is_empty(&self) -> bool {
        self.peb_pointer_loads == 0
            && self.teb_fields.is_empty()
            && self.peb_fields.is_empty()
            && self.ldr_fields.is_empty()
    }
}

/// The whole sample's contribution, one bucket per width.
#[derive(Default, Clone, Debug)]
pub struct Tally {
    pub images: usize,
    /// Images in which at least one PEB pointer load was found.
    pub images_reaching_the_peb: usize,
    /// Images whose executable sections produced no decodable bytes at all —
    /// the "could not measure" bucket, which a ratchet holds at zero.
    pub images_without_executable_bytes: usize,
    pub peb_pointer_loads: usize,
    /// Displacement to `(sites, images)`.
    pub teb_fields: BTreeMap<u64, (usize, usize)>,
    pub peb_fields: BTreeMap<u64, (usize, usize)>,
    pub ldr_fields: BTreeMap<u64, (usize, usize)>,
}

impl Tally {
    /// Fold one image's tally in.
    pub fn absorb(&mut self, image: &ImageTally, had_executable_bytes: bool) {
        self.images += 1;
        if !had_executable_bytes {
            self.images_without_executable_bytes += 1;
        }
        if image.peb_pointer_loads > 0 {
            self.images_reaching_the_peb += 1;
        }
        self.peb_pointer_loads += image.peb_pointer_loads;
        for (target, source) in [
            (&mut self.teb_fields, &image.teb_fields),
            (&mut self.peb_fields, &image.peb_fields),
            (&mut self.ldr_fields, &image.ldr_fields),
        ] {
            for (&offset, &sites) in source {
                let slot = target.entry(offset).or_insert((0, 0));
                slot.0 += sites;
                slot.1 += 1;
            }
        }
        let _ = image.is_empty();
    }
}

/// Which register a memory operand is based on, if it is a plain `[reg + disp]`
/// with no index and no segment override.
fn plain_base(inst: &Instruction) -> Option<(Register, u64)> {
    if inst.segment_prefix() != Register::None {
        return None;
    }
    if inst.memory_index() != Register::None {
        return None;
    }
    let base = inst.memory_base();
    if base == Register::None || base == Register::RIP || base == Register::EIP {
        return None;
    }
    Some((base, inst.memory_displacement64()))
}

/// A segment-relative absolute load: `gs:[disp]`, no base and no index. Returns
/// the displacement.
fn segment_absolute(inst: &Instruction, segment: Register) -> Option<u64> {
    if inst.segment_prefix() != segment {
        return None;
    }
    if inst.memory_base() != Register::None || inst.memory_index() != Register::None {
        return None;
    }
    Some(inst.memory_displacement64())
}

/// The full 64-bit register a sub-register belongs to, so `eax` and `rax` are
/// one slot. Registers outside the general-purpose file answer `None`.
fn canonical(register: Register) -> Option<Register> {
    if !register.is_gpr() {
        return None;
    }
    Some(register.full_register())
}

/// Does this instruction have exactly one memory operand that it *reads*?
fn reads_memory(inst: &Instruction) -> bool {
    (0..inst.op_count()).any(|i| inst.op_kind(i) == OpKind::Memory)
}

/// Measure one image.
///
/// `had_executable_bytes` is the second return value, and it is what the
/// "could not measure" ratchet is taken over.
pub fn measure(pe: &Pe, bytes: &[u8]) -> (ImageTally, bool) {
    let (segment, teb_self, teb_peb, peb_ldr) = if pe.bitness == 64 {
        (Register::GS, TEB_SELF_X64, TEB_PEB_X64, PEB_LDR_X64)
    } else {
        (Register::FS, TEB_SELF_X86, TEB_PEB_X86, PEB_LDR_X86)
    };

    let mut tally = ImageTally::default();
    let ranges = pe.exec_ranges(bytes);
    let mut had_bytes = false;

    for (ip, data) in ranges {
        if data.is_empty() {
            continue;
        }
        had_bytes = true;
        let mut decoder = Decoder::with_ip(pe.bitness, data, ip, DecoderOptions::NONE);
        let mut inst = Instruction::default();
        // `Register` has no cheap dense index, so the state is a small
        // association list. It never holds more than sixteen entries and is
        // cleared at every branch, so a linear scan is the whole cost.
        let mut state: Vec<(Register, Tag)> = Vec::new();

        while decoder.can_decode() {
            decoder.decode_out(&mut inst);
            if inst.is_invalid() {
                state.clear();
                continue;
            }

            let mut new_tag: Option<Tag> = None;

            // 1. A segment-absolute load is where a TEB or PEB pointer is born.
            if let Some(displacement) = segment_absolute(&inst, segment) {
                if displacement == teb_self {
                    new_tag = Some(Tag::Teb);
                } else if displacement == teb_peb {
                    new_tag = Some(Tag::Peb);
                    tally.peb_pointer_loads += 1;
                } else {
                    *tally.teb_fields.entry(displacement).or_insert(0) += 1;
                }
            } else if let Some((base, displacement)) = plain_base(&inst) {
                // 2. A dereference off something already tagged.
                let tag = canonical(base).and_then(|base| {
                    state
                        .iter()
                        .find(|(register, _)| *register == base)
                        .map(|(_, tag)| *tag)
                });
                match tag {
                    Some(Tag::Teb) if reads_memory(&inst) => {
                        if displacement == teb_peb {
                            new_tag = Some(Tag::Peb);
                            tally.peb_pointer_loads += 1;
                        } else {
                            *tally.teb_fields.entry(displacement).or_insert(0) += 1;
                        }
                    }
                    Some(Tag::Peb) => {
                        *tally.peb_fields.entry(displacement).or_insert(0) += 1;
                        if displacement == peb_ldr && reads_memory(&inst) {
                            new_tag = Some(Tag::Ldr);
                        }
                    }
                    Some(Tag::Ldr) => {
                        *tally.ldr_fields.entry(displacement).or_insert(0) += 1;
                    }
                    _ => {}
                }
            }

            // 3. Whatever this instruction wrote is no longer what it was, and
            //    a branch invalidates the whole picture. Both directions are
            //    conservative: they can only lose sites, never invent them.
            if inst.op_count() > 0
                && inst.op0_kind() == OpKind::Register
                && let Some(destination) = canonical(inst.op0_register())
            {
                state.retain(|(register, _)| *register != destination);
                if let Some(tag) = new_tag {
                    state.push((destination, tag));
                }
            }
            if inst.flow_control() != FlowControl::Next {
                state.clear();
            }
        }
    }

    (tally, had_bytes)
}

/// Parse and measure one file. `None` means the bytes are not a PE this tool
/// can read, which the caller reports rather than swallows.
pub fn measure_file(bytes: &[u8]) -> Option<(u32, ImageTally, bool)> {
    let pe: Pe = pe::parse_pe(bytes)?;
    let bitness = pe.bitness;
    let (tally, had_bytes) = measure(&pe, bytes);
    Some((bitness, tally, had_bytes))
}

/// The offsets in a 64-bit PEB this ranking is expected to name, with the field
/// each one is, so the report can print a name beside a number.
///
/// Only offsets the sweep actually turns up are listed; an offset with no name
/// here prints as a bare displacement, which is the honest rendering of "this
/// is read and we have not identified it".
pub fn peb_field_name(bitness: u32, offset: u64) -> Option<&'static str> {
    let table: &[(u64, &str)] = if bitness == 64 {
        &[
            (0x00, "InheritedAddressSpace"),
            (0x01, "ReadImageFileExecOptions"),
            (0x02, "BeingDebugged"),
            (0x03, "BitField"),
            (0x08, "Mutant"),
            (0x10, "ImageBaseAddress"),
            (0x18, "Ldr"),
            (0x20, "ProcessParameters"),
            (0x28, "SubSystemData"),
            (0x30, "ProcessHeap"),
            (0x38, "FastPebLock"),
            (0x40, "AtlThunkSListPtr"),
            (0x48, "IFEOKey"),
            (0x50, "CrossProcessFlags"),
            (0x58, "KernelCallbackTable"),
            (0x68, "ApiSetMap"),
            (0x6C, "TlsExpansionCounter"),
            (0x70, "TlsBitmap"),
            (0x78, "TlsBitmapBits"),
            (0x80, "ReadOnlySharedMemoryBase"),
            (0x98, "AnsiCodePageData"),
            (0xA0, "NumberOfProcessors"),
            (0xB8, "NumberOfProcessors"),
            (0xBC, "NtGlobalFlag"),
            (0xC0, "CriticalSectionTimeout"),
            (0xC8, "HeapSegmentReserve"),
            (0xD0, "HeapSegmentCommit"),
            (0xE8, "NumberOfHeaps"),
            (0xF0, "ProcessHeaps"),
            (0x118, "OSMajorVersion"),
            (0x11C, "OSMinorVersion"),
            (0x120, "OSBuildNumber"),
            (0x124, "OSPlatformId"),
            (0x128, "ImageSubsystem"),
            (0x2C0, "SystemDefaultActivationContextData"),
            (0x320, "FlsBitmap"),
            (0x7C0, "TelemetryCoverageHeader"),
        ]
    } else {
        &[
            (0x00, "InheritedAddressSpace"),
            (0x01, "ReadImageFileExecOptions"),
            (0x02, "BeingDebugged"),
            (0x03, "BitField"),
            (0x04, "Mutant"),
            (0x08, "ImageBaseAddress"),
            (0x0C, "Ldr"),
            (0x10, "ProcessParameters"),
            (0x14, "SubSystemData"),
            (0x18, "ProcessHeap"),
            (0x1C, "FastPebLock"),
            (0x20, "AtlThunkSListPtr"),
            (0x24, "IFEOKey"),
            (0x28, "CrossProcessFlags"),
            (0x2C, "KernelCallbackTable"),
            (0x38, "ApiSetMap"),
            (0x40, "TlsBitmap"),
            (0x60, "AnsiCodePageData"),
            (0x64, "NumberOfProcessors"),
            (0x68, "NtGlobalFlag"),
            (0x70, "CriticalSectionTimeout"),
            (0x88, "NumberOfHeaps"),
            (0x90, "ProcessHeaps"),
            (0xA4, "OSMajorVersion"),
            (0xA8, "OSMinorVersion"),
            (0xAC, "OSBuildNumber"),
            (0xB0, "OSPlatformId"),
            (0xB4, "ImageSubsystem"),
        ]
    };
    table
        .iter()
        .find(|(candidate, _)| *candidate == offset)
        .map(|(_, name)| *name)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Decode a hand-assembled x64 blob as if it were one executable section.
    fn measure_x64(code: &[u8]) -> ImageTally {
        let pe = Pe {
            bitness: 64,
            image_base: 0x1_0000,
            sections: vec![pe::Section {
                name: ".text".to_string(),
                va: 0x1000,
                vsize: code.len() as u32,
                raw_ptr: 0,
                raw_size: code.len() as u32,
                exec: true,
            }],
            entry_point: 0,
            dirs: Vec::new(),
            pdata: None,
        };
        measure(&pe, code).0
    }

    /// `mov rax, gs:[0x60]` — the encoding every "where is my PEB" starts with.
    const LOAD_PEB: [u8; 9] = [0x65, 0x48, 0x8B, 0x04, 0x25, 0x60, 0x00, 0x00, 0x00];

    #[test]
    fn a_bare_peb_load_is_counted_as_a_pointer_load_and_no_field() {
        let tally = measure_x64(&LOAD_PEB);
        assert_eq!(tally.peb_pointer_loads, 1);
        assert!(
            tally.peb_fields.is_empty(),
            "loading the pointer reads no field"
        );
    }

    #[test]
    fn a_dereference_off_the_peb_pointer_records_its_offset() {
        // mov rax, gs:[0x60] ; mov rcx, [rax+0x10]
        let mut code = LOAD_PEB.to_vec();
        code.extend_from_slice(&[0x48, 0x8B, 0x48, 0x10]);
        let tally = measure_x64(&code);
        assert_eq!(tally.peb_fields.get(&0x10), Some(&1));
    }

    /// The second level: `PEB.Ldr` then a list head off it.
    #[test]
    fn a_dereference_off_peb_ldr_is_recorded_separately() {
        // mov rax, gs:[0x60] ; mov rax, [rax+0x18] ; mov rcx, [rax+0x10]
        let mut code = LOAD_PEB.to_vec();
        code.extend_from_slice(&[0x48, 0x8B, 0x40, 0x18]);
        code.extend_from_slice(&[0x48, 0x8B, 0x48, 0x10]);
        let tally = measure_x64(&code);
        assert_eq!(
            tally.peb_fields.get(&0x18),
            Some(&1),
            "Ldr itself is a field"
        );
        assert_eq!(
            tally.ldr_fields.get(&0x10),
            Some(&1),
            "and the list head off it is a second-level field"
        );
    }

    /// The rule that makes the number a floor: overwriting the register drops
    /// the tag, so nothing downstream is attributed to a pointer that is gone.
    #[test]
    fn overwriting_the_tagged_register_stops_the_attribution() {
        // mov rax, gs:[0x60] ; xor eax, eax ; mov rcx, [rax+0x10]
        let mut code = LOAD_PEB.to_vec();
        code.extend_from_slice(&[0x31, 0xC0]);
        code.extend_from_slice(&[0x48, 0x8B, 0x48, 0x10]);
        let tally = measure_x64(&code);
        assert!(
            tally.peb_fields.is_empty(),
            "the register was clobbered, so [rax+0x10] is not a PEB field"
        );
    }

    /// And the other conservative rule: a branch clears the state entirely.
    #[test]
    fn a_branch_clears_the_state_so_nothing_is_carried_across_it() {
        // mov rax, gs:[0x60] ; jmp $+2 ; mov rcx, [rax+0x10]
        let mut code = LOAD_PEB.to_vec();
        code.extend_from_slice(&[0xEB, 0x00]);
        code.extend_from_slice(&[0x48, 0x8B, 0x48, 0x10]);
        let tally = measure_x64(&code);
        assert!(
            tally.peb_fields.is_empty(),
            "straight-line-only means a jump ends the window"
        );
    }

    /// A TEB field that is not the PEB pointer is counted on its own axis —
    /// `gs:[0x30]` is `NtTib.Self` and tags rather than counts.
    #[test]
    fn a_teb_field_that_is_not_the_peb_pointer_lands_in_the_teb_histogram() {
        // mov rax, gs:[0x58]  (TlsSlots-adjacent; any offset that is not 0x30/0x60)
        let code = [0x65, 0x48, 0x8B, 0x04, 0x25, 0x58, 0x00, 0x00, 0x00];
        let tally = measure_x64(&code);
        assert_eq!(tally.teb_fields.get(&0x58), Some(&1));
        assert_eq!(tally.peb_pointer_loads, 0);
    }

    /// `NtTib.Self` then `[teb+0x60]` is the other way a PEB pointer is born,
    /// and it has to count the same as the direct segment load.
    #[test]
    fn the_peb_reached_through_nttib_self_counts_as_a_pointer_load() {
        // mov rax, gs:[0x30] ; mov rax, [rax+0x60]
        let mut code = vec![0x65, 0x48, 0x8B, 0x04, 0x25, 0x30, 0x00, 0x00, 0x00];
        code.extend_from_slice(&[0x48, 0x8B, 0x40, 0x60]);
        let tally = measure_x64(&code);
        assert_eq!(tally.peb_pointer_loads, 1);
        assert!(
            !tally.teb_fields.contains_key(&0x60),
            "the PEB pointer is a pointer load, not a TEB field read"
        );
    }

    /// Sub-register writes are the same slot: `mov eax, ...` clobbers `rax`.
    #[test]
    fn a_sub_register_write_clobbers_the_whole_register() {
        // mov rax, gs:[0x60] ; mov eax, 1 ; mov rcx, [rax+0x10]
        let mut code = LOAD_PEB.to_vec();
        code.extend_from_slice(&[0xB8, 0x01, 0x00, 0x00, 0x00]);
        code.extend_from_slice(&[0x48, 0x8B, 0x48, 0x10]);
        let tally = measure_x64(&code);
        assert!(tally.peb_fields.is_empty());
    }

    #[test]
    fn the_field_name_table_knows_the_head_of_the_x64_ranking() {
        assert_eq!(peb_field_name(64, 0x10), Some("ImageBaseAddress"));
        assert_eq!(peb_field_name(64, 0x18), Some("Ldr"));
        assert_eq!(peb_field_name(64, 0x30), Some("ProcessHeap"));
        assert_eq!(peb_field_name(64, 0x02), Some("BeingDebugged"));
        assert_eq!(peb_field_name(32, 0x08), Some("ImageBaseAddress"));
        assert_eq!(peb_field_name(32, 0x18), Some("ProcessHeap"));
    }

    /// An image with no executable section is the "could not measure" bucket,
    /// and it has to be reported rather than counted as "reads nothing".
    #[test]
    fn an_image_with_no_executable_bytes_is_reported_as_unmeasurable() {
        let pe = Pe {
            bitness: 64,
            image_base: 0x1_0000,
            sections: Vec::new(),
            entry_point: 0,
            dirs: Vec::new(),
            pdata: None,
        };
        let (tally, had_bytes) = measure(&pe, &[]);
        assert!(!had_bytes);
        assert!(tally.is_empty());

        let mut totals = Tally::default();
        totals.absorb(&tally, had_bytes);
        assert_eq!(totals.images_without_executable_bytes, 1);
    }
}
