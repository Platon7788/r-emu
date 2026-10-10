//! The data map's sources in the code and the relocations (task K3f): the
//! widths the code accesses data at, and the strings the code or a
//! relocated pointer references.
//!
//! # Widths
//!
//! One decode of the code ([`scan_data_references`]) keeps every data
//! address an instruction names through a fixed operand, with the widths it
//! is read and written at. Accesses whose extents overlap are one
//! [`AccessGroup`]; the arbiter makes each group that starts in bytes no
//! claim covers one [`Width::Accessed`](super::Width::Accessed) item (VectRE
//! sign-off items 6 and 7: a summary width and a count, never the sites,
//! and one item marked mixed, never a split).
//!
//! # Strings
//!
//! A string is **referenced** when an instruction takes the address of its
//! first byte (a `lea`, a `push imm`, a `mov` of an immediate, a relocated
//! immediate) or a relocated word points at it (sign-off item 3: an
//! unreferenced run is not emitted). A load or a store through the address
//! is an access, not a reference that starts a string (task K3h). At a referenced address of a read-only data section the reader
//! tries a narrow reading (UTF-8, no control character but tab, line feed
//! and carriage return) and, at an even address, a UTF-16 one of Latin-1
//! characters (every code unit's high byte zero: wider UTF-16 text is not
//! told from data by its bytes alone, and stays unknown); a reading is
//! a string when a zero code unit ends at least two valid characters within
//! [`MAX_DATA_STRING_BYTES`] and before the section's file bytes end. A
//! narrow reading of two characters or more wins; the wide one is taken
//! only where the narrow one has at most one character (a UTF-16 string of
//! ASCII text reads narrow as one character). A one-character string is
//! ambiguous between the two and is not emitted. A string that holds a
//! relocated word is not one; on an image whose base relocations were not
//! read, neither is one that ends inside one pointer-aligned word whose
//! value is an address of the image (a pointer's low bytes, task K3h). Every string is `Inferred`: its proofs are the
//! reference and the terminator.
//!
//! A run of valid characters with no terminator within the cap or its
//! section is a `PE0258`; past the cap it is a ceiling too (`PE0259`, a
//! partial map).

use std::collections::BTreeMap;

use object::pe;

use super::arbiter::{Claim, Word};
use super::{Ceilings, ItemExtent, ItemKind, PartialReason, PointerTarget, StringEncoding};
use crate::cancel::{Cancelled, Checkpoint, PER_ITEM};
use crate::diagnostics::{
    DATA_MAP_CEILING, DATA_MAP_SOURCE_REFUSED, Diagnostics, Refusal, STRING_UNTERMINATED,
};
use crate::evidence::{ProofStep, Tier};
use crate::parsed_image::ParsedImage;
use crate::pe_image::PeImage;
use crate::rtti::code_scan::{AccessTally, scan_data_references};
use crate::rtti::scan::Module;
use crate::rtti::{PeRttiError, RecoverOptions};

/// The `PE0258`s listed one by one; the rest are counted in one more.
const LISTED_UNTERMINATED: usize = 64;

/// One accessed offset of an [`AccessGroup`].
#[derive(Debug, Clone, Copy)]
pub(super) struct Offset {
    pub(super) rva: u32,
    pub(super) tally: AccessTally,
    pub(super) site: u64,
}

/// Accesses whose extents overlap, as one run of bytes.
#[derive(Debug, Clone)]
pub(super) struct AccessGroup {
    pub(super) start: u32,
    pub(super) end: u32,
    /// Ascending; the first is at `start`.
    pub(super) offsets: Vec<Offset>,
}

/// What the code and the relocations gave.
#[derive(Default)]
pub(super) struct Found {
    /// The strings, as claims.
    pub(super) strings: Vec<Claim>,
    /// The access groups of the data sections, sorted and disjoint.
    pub(super) groups: Vec<AccessGroup>,
    /// The RVAs the code takes the address of or bases an indexed operand
    /// at, ascending: where it says an object or an array starts.
    pub(super) starts: Vec<u32>,
    /// The RVAs the code names at all, accessed or taken, ascending.
    pub(super) named: Vec<u32>,
    /// The RVAs the code writes through, ascending.
    pub(super) written: Vec<u32>,
}

/// A section as these readers see it.
#[derive(Debug, Clone, Copy)]
struct Section {
    start: u32,
    file_end: u32,
    end: u32,
    executable: bool,
    writable: bool,
}

fn sections_of(image: &PeImage) -> Vec<Section> {
    let mut out: Vec<Section> = image
        .sections()
        .iter()
        .filter(|s| s.mapped_size != 0)
        .map(|s| {
            let declared = if s.virtual_size == 0 {
                s.raw_size
            } else {
                s.virtual_size
            };
            let file = s.raw_size.min(declared).min(s.mapped_size);
            Section {
                start: s.rva,
                file_end: s.rva + file,
                end: s.end_rva(),
                executable: s.characteristics & pe::IMAGE_SCN_MEM_EXECUTE.0 != 0
                    || s.characteristics & pe::IMAGE_SCN_CNT_CODE.0 != 0,
                writable: s.characteristics & pe::IMAGE_SCN_MEM_WRITE.0 != 0,
            }
        })
        .collect();
    out.sort_unstable_by_key(|s| s.start);
    out
}

fn section_at(sections: &[Section], rva: u32) -> Option<&Section> {
    let after = sections.partition_point(|s| s.start <= rva);
    let section = sections.get(after.checked_sub(1)?)?;
    (rva < section.end).then_some(section)
}

/// A `PE0259` and its partial reason.
fn ceiling(
    diagnostics: &mut Diagnostics,
    partial: &mut Vec<PartialReason>,
    limit: &'static str,
    cap: u64,
    reached: u64,
    what: &str,
) {
    diagnostics.push(Refusal::degraded(
        "data map ceiling",
        format!(
            "the data map reached its ceiling {limit} ({cap}): the count reached is {reached}, and {what}"
        ),
        DATA_MAP_CEILING,
    ));
    partial.push(PartialReason::Ceiling {
        limit,
        cap,
        reached,
    });
}

/// The widths and strings of `parsed`. `words` are the relocated words the
/// map gathered; `relocated_words_read` says the base relocations were read,
/// so `words` is every pointer word the image has.
pub(super) fn gather(
    parsed: &ParsedImage<'_>,
    words: &[Word],
    relocated_words_read: bool,
    ceilings: &Ceilings,
    checkpoint: &Checkpoint<'_>,
    diagnostics: &mut Diagnostics,
    partial: &mut Vec<PartialReason>,
) -> Result<Found, Cancelled> {
    let image = parsed.image();
    let base = image.base();
    let sections = sections_of(image);

    // --- The code's data references.
    // Behind guards (task K3h): a Chromium image's references, dropped on
    // the caller's thread, held a cancel's return past its bound.
    let refs = checkpoint.heavy(match Module::from_parsed_under(parsed, &RecoverOptions::new(), checkpoint) {
        Ok(module) => {
            let refs = scan_data_references(&module, ceilings.references, checkpoint)?;
            drop(module);
            if refs.dropped > 0 {
                ceiling(
                    diagnostics,
                    partial,
                    "MAX_DATA_REFERENCED_ADDRESSES",
                    ceilings.references as u64,
                    ceilings.references as u64 + refs.dropped,
                    &format!(
                        "the {} namings of new addresses past it are not read for widths or strings",
                        refs.dropped
                    ),
                );
            }
            if let Some(limit) = refs.capped {
                ceiling(
                    diagnostics,
                    partial,
                    limit,
                    crate::limits::MAX_CODE_SCAN_BYTES_PER_IMAGE,
                    refs.decoded,
                    "the code past it is not read for widths or strings",
                );
            }
            refs.refs
        }
        Err(PeRttiError::Cancelled) => return Err(Cancelled),
        Err(error) => {
            diagnostics.push(Refusal::degraded(
                "the code scan",
                format!(
                    "the data map is built without the code's data references, which were not read: {error}"
                ),
                DATA_MAP_SOURCE_REFUSED,
            ));
            partial.push(PartialReason::SourceRefused {
                source: "the code scan",
            });
            BTreeMap::new()
        }
    });
    checkpoint.check()?;
    let rva_of = |va: u64| -> Option<u32> {
        let rva = va.checked_sub(base)?;
        (rva < image.size_of_image())
            .then(|| u32::try_from(rva).ok())
            .flatten()
    };

    // --- Access groups: overlapping accesses in data sections.
    let mut groups = checkpoint.heavy(Vec::<AccessGroup>::new());
    let mut stride = checkpoint.stride(PER_ITEM);
    for (&va, reference) in refs.iter() {
        if stride.tick() {
            return Err(Cancelled);
        }
        let tally = reference.accesses;
        let Some(widest) = tally.widths().iter().map(|w| w.0).max() else {
            continue;
        };
        let Some(rva) = rva_of(va) else { continue };
        if section_at(&sections, rva).is_none_or(|s| s.executable) {
            continue;
        }
        let offset = Offset {
            rva,
            tally,
            site: reference.site,
        };
        let end = rva.saturating_add(u32::from(widest));
        match groups.last_mut() {
            Some(group) if rva < group.end => {
                group.end = group.end.max(end);
                group.offsets.push(offset);
            }
            _ => groups.push(AccessGroup {
                start: rva,
                end,
                offsets: vec![offset],
            }),
        }
    }

    // --- String candidates: an address the code takes, or a relocated word
    // points at. A load or a store through an address (`mov r, [X]`, `call
    // [X]`) says X is accessed at a width; it never starts a string there
    // (task K3h: on a stripped image a pointer word's low bytes read as a
    // short string).
    // rva -> (the first code site taking it, the first relocated word).
    let mut candidates = checkpoint.heavy(BTreeMap::<u32, (Option<u64>, Option<u32>)>::new());
    // What the pointer tables are held to (task K3h): the addresses the code
    // takes or bases an indexed operand at, and the addresses it names at
    // all (accessed or taken), both ascending.
    let mut starts = checkpoint.heavy(Vec::<u32>::new());
    let mut named = checkpoint.heavy(Vec::<u32>::new());
    let mut written = checkpoint.heavy(Vec::<u32>::new());
    for (&va, reference) in refs.iter() {
        if stride.tick() {
            return Err(Cancelled);
        }
        let Some(rva) = rva_of(va) else { continue };
        if let Some(site) = reference.taken {
            candidates.entry(rva).or_default().0 = Some(site);
        }
        if reference.taken.is_some() || reference.array_base {
            starts.push(rva);
        }
        if reference.taken.is_some() || reference.accesses.count() > 0 {
            named.push(rva);
        }
        if reference.written {
            written.push(rva);
        }
    }
    drop(refs);
    let mut relocated: Vec<(u32, u32)> = Vec::new();
    for word in words {
        if stride.tick() {
            return Err(Cancelled);
        }
        relocated.push((word.start, word.start.saturating_add(u32::from(word.width))));
        if let PointerTarget::Data(rva) = word.target {
            let entry = candidates.entry(rva).or_default();
            if entry.1.is_none() {
                entry.1 = Some(word.start);
            }
        }
    }
    let relocated = super::arbiter::sorted_under(relocated, |r| *r, checkpoint)?;

    let mut strings: Vec<Claim> = Vec::new();
    let mut scanned: u64 = 0;
    let mut unread: u64 = 0;
    let mut over_cap: u64 = 0;
    let mut unterminated: Vec<String> = Vec::new();
    let mut unlisted: u64 = 0;
    let cap = ceilings.string_bytes;
    for (&rva, &(site, word)) in candidates.iter() {
        if stride.tick() {
            return Err(Cancelled);
        }
        let Some(section) = section_at(&sections, rva) else {
            continue;
        };
        if section.executable || section.writable || rva >= section.file_end {
            continue;
        }
        // Room for both readings and their terminators.
        let window = ((section.file_end - rva) as usize).min(cap + 2);
        if scanned + window as u64 > ceilings.string_scan {
            unread += 1;
            continue;
        }
        scanned += window as u64;
        let Some(bytes) = crate::work_meter::image(image).get(rva as usize..rva as usize + window)
        else {
            continue;
        };
        let narrow = read_narrow(&bytes, cap);
        let wide = if rva % 2 == 0 {
            read_wide(&bytes, cap)
        } else {
            Reading::Invalid
        };
        let short = narrow.chars() <= 1;
        let (encoding, reading) = match (narrow, wide) {
            (n @ Reading::Ended { chars, .. }, _) if chars >= 2 => (StringEncoding::Narrow, n),
            (_, w @ Reading::Ended { chars, .. }) if chars >= 2 && short => {
                (StringEncoding::Utf16, w)
            }
            (n @ Reading::Open { chars }, _) if chars >= 2 => (StringEncoding::Narrow, n),
            (_, w @ Reading::Open { chars }) if chars >= 2 && short => (StringEncoding::Utf16, w),
            _ => continue,
        };
        let unit: u32 = match encoding {
            StringEncoding::Narrow => 1,
            StringEncoding::Utf16 => 2,
        };
        match reading {
            Reading::Ended {
                chars,
                bytes: length,
            } => {
                let end = rva + length as u32 + unit;
                // A reference into a string already read, ending at its
                // terminator, is its tail (`lea rdx, [s + 2]`), not a
                // string of its own.
                if let Some(last) = strings.last()
                    && last.end == end
                    && last.start < rva
                {
                    continue;
                }
                // A string holds no relocated word.
                let first = relocated.partition_point(|w| w.1 <= rva);
                if relocated.get(first).is_some_and(|w| w.0 < end) {
                    continue;
                }
                // Where no base relocation says which words are pointers,
                // a "string" ending inside one aligned word whose value is
                // an address of the image is that pointer's low bytes
                // (task K3h: `__dyn_tls_init_callback`, whose address the
                // CRT takes, reads as two or three characters and a zero).
                if !relocated_words_read && pointer_shaped(image, &bytes, rva, end) {
                    continue;
                }
                let mut proofs = Vec::new();
                if let Some(site) = site {
                    proofs.push(ProofStep::CodeReference {
                        site,
                        address: base + u64::from(rva),
                    });
                }
                if let Some(from) = word {
                    proofs.push(ProofStep::PointerReference {
                        from: base + u64::from(from),
                        to: base + u64::from(rva),
                    });
                }
                proofs.push(ProofStep::StringTerminator {
                    at: base + u64::from(end - unit),
                    unit: unit as u8,
                });
                strings.push(Claim {
                    start: rva,
                    end,
                    extent: ItemExtent::Stated,
                    kind: ItemKind::String { encoding, chars },
                    name: None,
                    tier: Tier::Inferred,
                    proofs,
                });
            }
            Reading::Open { .. } => {
                let read = window.min(cap);
                let past_cap = read >= cap;
                if past_cap {
                    over_cap += 1;
                }
                if unterminated.len() < LISTED_UNTERMINATED {
                    unterminated.push(format!(
                        "the {} run of characters referenced at {:#x} has no terminator in the {read} bytes read: it runs past {}, and it is not a string of the map",
                        match encoding {
                            StringEncoding::Narrow => "narrow",
                            StringEncoding::Utf16 => "UTF-16",
                        },
                        base + u64::from(rva),
                        if past_cap {
                            format!("MAX_DATA_STRING_BYTES ({cap})")
                        } else {
                            format!(
                                "its section's bytes, which end at {:#x}",
                                base + u64::from(section.file_end)
                            )
                        }
                    ));
                } else {
                    unlisted += 1;
                }
            }
            Reading::Invalid => {}
        }
    }
    for why in unterminated {
        diagnostics.push(Refusal::degraded(
            "data map strings",
            why,
            STRING_UNTERMINATED,
        ));
    }
    if unlisted > 0 {
        diagnostics.push(Refusal::degraded(
            "data map strings",
            format!(
                "{unlisted} more referenced runs of characters have no terminator within the cap or their section; they are not strings of the map"
            ),
            STRING_UNTERMINATED,
        ));
    }
    if over_cap > 0 {
        ceiling(
            diagnostics,
            partial,
            "MAX_DATA_STRING_BYTES",
            cap as u64,
            cap as u64,
            &format!(
                "{over_cap} referenced run(s) of characters reached it with no terminator (PE0258): they are not in the map as strings"
            ),
        );
    }
    if unread > 0 {
        ceiling(
            diagnostics,
            partial,
            "MAX_DATA_STRING_SCAN_BYTES",
            ceilings.string_scan,
            scanned,
            &format!("the {unread} referenced address(es) past it are not read as strings"),
        );
    }
    Ok(Found {
        strings,
        groups: groups.into_inner(),
        starts: starts.into_inner(),
        named: named.into_inner(),
        written: written.into_inner(),
    })
}

/// Whether the bytes at `rva` (`bytes`, read from there), as a string
/// ending at `end`, are rather a pointer: `rva` is aligned to the image's
/// pointer width, the string and its terminator lie inside that one word,
/// and the word's value is an address inside the image.
fn pointer_shaped(image: &PeImage, bytes: &[u8], rva: u32, end: u32) -> bool {
    let width: u32 = if image.is_64_bit() { 8 } else { 4 };
    if rva % width != 0 || end.checked_sub(rva).is_none_or(|len| len > width) {
        return false;
    }
    let value = match bytes.get(..width as usize) {
        Some(&[a, b, c, d]) => u64::from(u32::from_le_bytes([a, b, c, d])),
        Some(word) => match <[u8; 8]>::try_from(word) {
            Ok(word) => u64::from_le_bytes(word),
            Err(_) => return false,
        },
        None => return false,
    };
    value
        .checked_sub(image.base())
        .is_some_and(|offset| offset < u64::from(image.size_of_image()))
}

/// One reading of the bytes at a referenced address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reading {
    /// `chars` valid characters in `bytes` bytes, then a zero code unit.
    Ended { chars: u32, bytes: usize },
    /// `chars` valid characters up to the end of what was read, no zero unit.
    Open { chars: u32 },
    /// Not a run of valid characters.
    Invalid,
}

impl Reading {
    fn chars(self) -> u32 {
        match self {
            Reading::Ended { chars, .. } | Reading::Open { chars } => chars,
            Reading::Invalid => 0,
        }
    }
}

/// Whether `c` may stand in a string of the map.
fn valid(c: char) -> bool {
    !c.is_control() || matches!(c, '\t' | '\n' | '\r')
}

/// The narrow reading of `bytes`: at most `cap` characters' bytes, then a
/// NUL.
fn read_narrow(bytes: &[u8], cap: usize) -> Reading {
    let limit = bytes.len().min(cap + 1);
    match bytes[..limit].iter().position(|b| *b == 0) {
        Some(n) => match std::str::from_utf8(&bytes[..n]) {
            Ok(text) if text.chars().all(valid) => Reading::Ended {
                chars: text.chars().count() as u32,
                bytes: n,
            },
            _ => Reading::Invalid,
        },
        None => {
            let run = &bytes[..limit.min(cap)];
            // A cut inside a character is the end of what was read, not an
            // invalid byte.
            let text = match std::str::from_utf8(run) {
                Ok(text) => text,
                Err(e) if e.error_len().is_none() => {
                    std::str::from_utf8(&run[..e.valid_up_to()]).unwrap_or_default()
                }
                Err(_) => return Reading::Invalid,
            };
            if text.chars().all(valid) {
                Reading::Open {
                    chars: text.chars().count() as u32,
                }
            } else {
                Reading::Invalid
            }
        }
    }
}

/// The UTF-16 reading of `bytes`: at most `cap` bytes of code units, then a
/// zero unit.
fn read_wide(bytes: &[u8], cap: usize) -> Reading {
    let limit = bytes.len().min(cap + 2) / 2;
    let units: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .take(limit)
        .map(|p| u16::from_le_bytes(*p))
        .collect();
    let (run, ended) = match units.iter().position(|u| *u == 0) {
        Some(k) => (&units[..k], true),
        None => (&units[..units.len().min(cap / 2)], false),
    };
    let mut chars = 0u32;
    let mut decoded = char::decode_utf16(run.iter().copied()).peekable();
    while let Some(next) = decoded.next() {
        match next {
            Ok(c) if u32::from(c) <= 0xFF && valid(c) => chars += 1,
            // A high surrogate cut at the end of what was read.
            Err(e)
                if !ended
                    && decoded.peek().is_none()
                    && (0xD800..0xDC00).contains(&e.unpaired_surrogate()) => {}
            _ => return Reading::Invalid,
        }
    }
    if ended {
        Reading::Ended {
            chars,
            bytes: run.len() * 2,
        }
    } else {
        Reading::Open { chars }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_narrow_reading_ends_at_its_nul_and_refuses_controls() {
        assert_eq!(
            read_narrow(b"hello\0rest", 4096),
            Reading::Ended { chars: 5, bytes: 5 }
        );
        assert_eq!(read_narrow(b"\x01bad\0", 4096), Reading::Invalid);
        assert_eq!(read_narrow(b"tab\there\0", 4096).chars(), 8);
        assert_eq!(read_narrow(b"abcdef", 4), Reading::Open { chars: 4 });
        assert_eq!(read_narrow(b"\xff\xfe\0", 4096), Reading::Invalid);
    }

    #[test]
    fn a_wide_reading_of_ascii_text_reads_one_narrow_character() {
        let wide: Vec<u8> = "wide\0".encode_utf16().flat_map(u16::to_le_bytes).collect();
        assert_eq!(
            read_wide(&wide, 4096),
            Reading::Ended { chars: 4, bytes: 8 }
        );
        assert_eq!(read_narrow(&wide, 4096).chars(), 1);
        assert_eq!(
            read_wide(&[0x00, 0xD8, 0x41, 0x00, 0, 0], 4096),
            Reading::Invalid
        );
        // Units past Latin-1 are not told from data.
        assert_eq!(read_wide(b"\x01\x02ctl\0\0", 4096), Reading::Invalid);
    }
}
