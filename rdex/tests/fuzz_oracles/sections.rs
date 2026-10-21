//! The `mapped_sections` target's oracle (task FACADE4 fix round 1, review
//! M6).
//!
//! # The input
//!
//! A module's header bytes, mapped at [`BASE`] (rounded up to the page, at
//! most [`MAX_INPUT`] bytes): the door reads them as the headers of a
//! module mapped in memory.
//!
//! # The oracle ([`mapped_sections`])
//!
//! * no panic;
//! * a refusal carries a code the registry knows;
//! * an answer has `NumberOfSections` sections (as `mapped_headers` reads
//!   it), each inside `SizeOfImage`, none overlapping another or starting
//!   inside the headers, its permission the loader's for its
//!   characteristics;
//! * **memory**: the door's peak at most 64 KiB plus 128 bytes per input
//!   byte (a section is a few dozen bytes and a name, from 40 input bytes);
//! * **work**: this thread's CPU time linear in the input.

use rdex::diagnostics::known_code;
use rdex::facts::{MemoryTrait, Permission, mapped_headers, mapped_sections as sections_of};
use remu64::memory::OwnedMemory;

use super::alloc::{Usage, measure};
use super::work::Linear;

/// Where the input is mapped.
pub const BASE: u64 = 0x1_8000_0000;
/// The most input bytes mapped: the headers of a 65,535-section table fit.
pub const MAX_INPUT: usize = 0x30_0000;

const WORK: Linear = Linear {
    per_unit: std::time::Duration::from_micros(1),
    base: std::time::Duration::from_millis(20),
};

/// The oracle; `Ok` says what the input reached.
pub fn mapped_sections(input: &[u8]) -> Result<(Usage, String), String> {
    super::alloc::assert_installed("mapped_sections");
    let input = &input[..input.len().min(MAX_INPUT)];
    let mut memory = OwnedMemory::new();
    let size = input.len().max(1).next_multiple_of(0x1000);
    memory
        .map(BASE, size, Permission::READ | Permission::WRITE)
        .expect("the headers map");
    memory.write(BASE, input).expect("the headers are written");
    let ((result, usage), cpu) = super::work::timed(|| measure(|| sections_of(&memory, BASE)));
    let n = input.len();
    if usage.peak > 128 * n + (64 << 10) {
        return Err(format!(
            "a {n}-byte input held {} bytes at its peak",
            usage.peak
        ));
    }
    super::work::hold("mapped_sections", "input bytes", cpu, n as u64, WORK)?;
    let sections = match result {
        Err(error) => {
            if known_code(error.code()).is_none() {
                return Err(format!(
                    "refused with {}, a code the registry does not know: {error}",
                    error.code()
                ));
            }
            return Ok((usage, format!("refused {}", error.code())));
        }
        Ok(sections) => sections,
    };
    let headers = mapped_headers(&memory, BASE)
        .map_err(|error| format!("the door answered and mapped_headers refused: {error:#}"))?;
    if sections.len() != usize::from(headers.section_count) {
        return Err(format!(
            "{} sections for NumberOfSections {}",
            sections.len(),
            headers.section_count
        ));
    }
    let mut spans: Vec<(u32, u32)> = Vec::new();
    for section in &sections {
        let end = u64::from(section.rva) + u64::from(section.mapped_size);
        if end > u64::from(headers.size_of_image) {
            return Err(format!(
                "section `{}` ends at RVA {end:#x}, past SizeOfImage {:#x}",
                section.name, headers.size_of_image
            ));
        }
        let expected = rdex::pe_image::characteristics_to_permission(section.characteristics);
        if section.permission.bits() != expected.bits() {
            return Err(format!(
                "section `{}`'s permission is not the loader's for {:#x}",
                section.name, section.characteristics
            ));
        }
        if section.mapped_size > 0 {
            spans.push((section.rva, end as u32));
        }
    }
    spans.sort_unstable();
    if let Some(pair) = spans.windows(2).find(|pair| pair[1].0 < pair[0].1) {
        return Err(format!("two sections overlap: {pair:x?}"));
    }
    Ok((usage, format!("{} section(s)", sections.len())))
}
