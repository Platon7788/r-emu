//! The stripped witness (task K3h, the K3 design's "The stripped witness"):
//! the transformations that take one evidence source out of a `globals`
//! witness binary, so the data map can be measured against the **same**
//! truth with less to read.
//!
//! Real samples rarely carry everything an honest MSVC build does: packers
//! and cleaners erase the debug directory (and its POGO record), EXEs ship
//! with their relocations stripped, and RTTI names get scrubbed. Each
//! [`Variant`] removes one of those, and [`Variant::Stripped`] all three:
//!
//! * [`Variant::NoDebug`]: the debug directory's entries and every payload
//!   they point at (POGO, CodeView, the rest) zeroed, and the data
//!   directory's debug slot zeroed;
//! * [`Variant::NoRelocs`]: the base relocation blocks zeroed, the data
//!   directory's relocation slot zeroed, `IMAGE_FILE_RELOCS_STRIPPED` set,
//!   and `IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE` and `HIGH_ENTROPY_VA`
//!   cleared (what `link /FIXED` writes: an image that cannot move does not
//!   claim ASLR);
//! * [`Variant::NoRttiNames`]: the name of every RTTI `TypeDescriptor`
//!   (`.?AV…@@`, `.?AU…@@`, `.?AT…@@`, `.?AW4…@@`) overwritten with a
//!   same-length neutral name: the `.?A` prefix, the kind letter and the
//!   `@@` stay, the body becomes a token of capital letters, one per
//!   distinct name in order of first appearance. The layout is unchanged;
//!   only the names are lost. [`Stripped::renamed`] records each
//!   (original, neutral) pair, so the eval can judge a class claim by the
//!   descriptor it names rather than by its spelling.
//!
//! Nothing moves: every transformation overwrites bytes in place, so every
//! RVA the truth names is still the same byte. The functions are pure and
//! deterministic (the same input gives the same output, byte for byte),
//! and depend on `std` alone, so `xtask` (which writes the variants of the
//! sixteen builds), the `class_eval` example (which measures them) and
//! `tests/class_witness_replay.rs` (which applies them to the pinned build
//! in the gate) compile this one file.
//!
//! Robustness: every offset is computed with checked arithmetic, and the
//! work is held to [`MAX_STRIP_WORK`], charged before each unit (a debug
//! entry, a scanned byte of the descriptor search); a hostile header that
//! would exceed it is refused, never truncated silently.

/// One stripped variant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Variant {
    /// No debug directory: no POGO record, no CodeView.
    NoDebug,
    /// No base relocations: `IMAGE_FILE_RELOCS_STRIPPED`.
    NoRelocs,
    /// No RTTI type names: each descriptor's name neutral.
    NoRttiNames,
    /// All three.
    Stripped,
}

/// Every variant, in the order the reports list them.
pub const VARIANTS: [Variant; 4] = [
    Variant::NoDebug,
    Variant::NoRelocs,
    Variant::NoRttiNames,
    Variant::Stripped,
];

impl Variant {
    /// The variant's short key: the suffix of its label (`<config>~<key>`).
    pub fn key(self) -> &'static str {
        match self {
            Variant::NoDebug => "nodebug",
            Variant::NoRelocs => "norelocs",
            Variant::NoRttiNames => "nonames",
            Variant::Stripped => "stripped",
        }
    }

    /// The variant of a key.
    pub fn of_key(key: &str) -> Option<Variant> {
        VARIANTS.into_iter().find(|v| v.key() == key)
    }

    /// Whether the variant removes the debug directory.
    pub fn removes_debug(self) -> bool {
        matches!(self, Variant::NoDebug | Variant::Stripped)
    }

    /// Whether the variant strips the base relocations.
    pub fn removes_relocations(self) -> bool {
        matches!(self, Variant::NoRelocs | Variant::Stripped)
    }

    /// Whether the variant overwrites the RTTI type names.
    pub fn removes_rtti_names(self) -> bool {
        matches!(self, Variant::NoRttiNames | Variant::Stripped)
    }
}

/// The label of `config`'s `variant`: `<config>~<key>`.
pub fn variant_label(config: &str, variant: Variant) -> String {
    format!("{config}~{}", variant.key())
}

/// A transformed image.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stripped {
    /// The image's bytes, the same length as the input's.
    pub bytes: Vec<u8>,
    /// (original, neutral) of each descriptor name overwritten, in order of
    /// first appearance: the whole names, `.?AV…@@` included.
    pub renamed: Vec<(String, String)>,
    /// How many debug entries were zeroed (0 when the variant keeps them).
    pub debug_entries: usize,
    /// How many bytes of relocation blocks were zeroed.
    pub relocation_bytes: usize,
    /// How many descriptors' names were overwritten.
    pub descriptors: usize,
}

/// The most units of work one transformation does: a debug entry, or a byte
/// the descriptor search looks at. Far above the witness (the largest
/// `globals` build, x64 /Od /MT, is 563,712 bytes), and a hostile header
/// that asks for more is refused.
pub const MAX_STRIP_WORK: u64 = 1 << 28;
/// The most debug directory entries read: a real image has a handful.
pub const MAX_DEBUG_ENTRIES: u32 = 256;
/// The longest descriptor name overwritten (longer is not a name).
pub const MAX_DESCRIPTOR_NAME: usize = 4096;

/// `IMAGE_FILE_RELOCS_STRIPPED`.
const IMAGE_FILE_RELOCS_STRIPPED: u16 = 0x0001;
/// `IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA`.
const DLL_HIGH_ENTROPY_VA: u16 = 0x0020;
/// `IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE`.
const DLL_DYNAMIC_BASE: u16 = 0x0040;
/// `IMAGE_SCN_MEM_EXECUTE`.
const SCN_MEM_EXECUTE: u32 = 0x2000_0000;
/// `IMAGE_DIRECTORY_ENTRY_BASERELOC`.
const DIR_BASERELOC: u32 = 5;
/// `IMAGE_DIRECTORY_ENTRY_DEBUG`.
const DIR_DEBUG: u32 = 6;
/// `sizeof(IMAGE_DEBUG_DIRECTORY)`.
const DEBUG_ENTRY: u32 = 28;

/// The work done so far, charged before each unit.
struct Budget(u64);

impl Budget {
    fn charge(&mut self, units: u64, what: &str) -> Result<(), String> {
        self.0 = self
            .0
            .checked_add(units)
            .filter(|n| *n <= MAX_STRIP_WORK)
            .ok_or_else(|| {
                format!("{what}: the transformation would exceed MAX_STRIP_WORK ({MAX_STRIP_WORK} units); refused")
            })?;
        Ok(())
    }
}

/// One section header, as the transformations need it.
#[derive(Debug, Clone, Copy)]
struct Section {
    rva: u32,
    virtual_size: u32,
    raw_size: u32,
    raw_offset: u32,
    characteristics: u32,
}

/// The headers the transformations read.
struct Headers {
    /// File offset of `IMAGE_FILE_HEADER.Characteristics`.
    file_characteristics: usize,
    /// File offset of `IMAGE_OPTIONAL_HEADER.DllCharacteristics`.
    dll_characteristics: usize,
    /// File offset of the data directory array, and its entry count.
    directories: usize,
    directory_count: u32,
    /// The pointer width, 4 or 8.
    ptr: usize,
    sections: Vec<Section>,
}

fn read_u16(bytes: &[u8], at: usize) -> Result<u16, String> {
    let end = at.checked_add(2).ok_or("an offset overflows")?;
    let b = bytes
        .get(at..end)
        .ok_or_else(|| format!("a u16 at {at:#x} is past the file's end"))?;
    Ok(u16::from_le_bytes([b[0], b[1]]))
}

fn read_u32(bytes: &[u8], at: usize) -> Result<u32, String> {
    let end = at.checked_add(4).ok_or("an offset overflows")?;
    let b = bytes
        .get(at..end)
        .ok_or_else(|| format!("a u32 at {at:#x} is past the file's end"))?;
    Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn write_u16(bytes: &mut [u8], at: usize, value: u16) -> Result<(), String> {
    let end = at.checked_add(2).ok_or("an offset overflows")?;
    bytes
        .get_mut(at..end)
        .ok_or_else(|| format!("a u16 at {at:#x} is past the file's end"))?
        .copy_from_slice(&value.to_le_bytes());
    Ok(())
}

/// Zero `len` bytes at file offset `at`, all of them inside the file.
fn zero(bytes: &mut [u8], at: usize, len: usize) -> Result<(), String> {
    let end = at.checked_add(len).ok_or("an offset overflows")?;
    bytes
        .get_mut(at..end)
        .ok_or_else(|| format!("{len} bytes at {at:#x} run past the file's end"))?
        .fill(0);
    Ok(())
}

fn headers(bytes: &[u8]) -> Result<Headers, String> {
    if bytes.get(..2) != Some(b"MZ") {
        return Err("no MZ header".into());
    }
    let pe = read_u32(bytes, 0x3c)? as usize;
    let sig_end = pe.checked_add(4).ok_or("e_lfanew overflows")?;
    if bytes.get(pe..sig_end) != Some(b"PE\0\0") {
        return Err("no PE signature".into());
    }
    let file = sig_end;
    let sections = read_u16(bytes, file.checked_add(2).ok_or("overflow")?)?;
    let optional_size = read_u16(bytes, file.checked_add(16).ok_or("overflow")?)?;
    let optional = file.checked_add(20).ok_or("overflow")?;
    let (ptr, count_at, directories) = match read_u16(bytes, optional)? {
        0x10b => (4, 92, 96),
        0x20b => (8, 108, 112),
        magic => return Err(format!("optional header magic {magic:#x}")),
    };
    let directory_count = read_u32(bytes, optional.checked_add(count_at).ok_or("overflow")?)?;
    let mut table = optional
        .checked_add(usize::from(optional_size))
        .ok_or("the section table's offset overflows")?;
    let mut out = Vec::new();
    for _ in 0..sections {
        out.push(Section {
            virtual_size: read_u32(bytes, table.checked_add(8).ok_or("overflow")?)?,
            rva: read_u32(bytes, table.checked_add(12).ok_or("overflow")?)?,
            raw_size: read_u32(bytes, table.checked_add(16).ok_or("overflow")?)?,
            raw_offset: read_u32(bytes, table.checked_add(20).ok_or("overflow")?)?,
            characteristics: read_u32(bytes, table.checked_add(36).ok_or("overflow")?)?,
        });
        table = table.checked_add(40).ok_or("the section table overflows")?;
    }
    Ok(Headers {
        file_characteristics: file.checked_add(18).ok_or("overflow")?,
        dll_characteristics: optional.checked_add(70).ok_or("overflow")?,
        directories: optional.checked_add(directories).ok_or("overflow")?,
        directory_count,
        ptr,
        sections: out,
    })
}

impl Headers {
    /// The file offset of data directory `index`'s slot, if the header has it.
    fn directory_slot(&self, index: u32) -> Option<usize> {
        (index < self.directory_count)
            .then(|| {
                self.directories
                    .checked_add(usize::try_from(index).ok()?.checked_mul(8)?)
            })
            .flatten()
    }

    /// The file offset of `len` bytes at `rva`, all inside one section's raw
    /// data.
    fn file_offset(&self, rva: u32, len: u32) -> Option<usize> {
        self.sections.iter().find_map(|s| {
            let delta = rva.checked_sub(s.rva)?;
            let end = delta.checked_add(len)?;
            (end <= s.raw_size && end <= s.virtual_size.max(s.raw_size))
                .then(|| usize::try_from(s.raw_offset.checked_add(delta)?).ok())
                .flatten()
        })
    }
}

/// `image` with `variant`'s sources taken out (module doc).
pub fn strip(image: &[u8], variant: Variant) -> Result<Stripped, String> {
    let headers = headers(image)?;
    let mut out = Stripped {
        bytes: image.to_vec(),
        renamed: Vec::new(),
        debug_entries: 0,
        relocation_bytes: 0,
        descriptors: 0,
    };
    let mut budget = Budget(0);
    if variant.removes_debug() {
        out.debug_entries = strip_debug(&headers, &mut out.bytes, &mut budget)?;
    }
    if variant.removes_relocations() {
        out.relocation_bytes = strip_relocations(&headers, &mut out.bytes)?;
    }
    if variant.removes_rtti_names() {
        out.renamed = neutral_names(&headers, &mut out.bytes, &mut budget, &mut out.descriptors)?;
    }
    Ok(out)
}

/// Zero the debug directory's entries, their payloads, and its slot; the
/// number of entries zeroed.
fn strip_debug(headers: &Headers, bytes: &mut [u8], budget: &mut Budget) -> Result<usize, String> {
    let Some(slot) = headers.directory_slot(DIR_DEBUG) else {
        return Ok(0);
    };
    let rva = read_u32(bytes, slot)?;
    let size = read_u32(bytes, slot.checked_add(4).ok_or("overflow")?)?;
    let mut zeroed = 0usize;
    if rva != 0 && size != 0 {
        let count = size / DEBUG_ENTRY;
        if count > MAX_DEBUG_ENTRIES {
            return Err(format!(
                "the debug directory states {count} entries, over MAX_DEBUG_ENTRIES ({MAX_DEBUG_ENTRIES}); refused"
            ));
        }
        let table = headers.file_offset(rva, size).ok_or_else(|| {
            format!("the debug directory at {rva:#x} (+{size:#x}) is not in the file")
        })?;
        for i in 0..count {
            budget.charge(1, "the debug directory")?;
            let entry = table
                .checked_add(
                    usize::try_from(i.checked_mul(DEBUG_ENTRY).ok_or("overflow")?)
                        .map_err(|e| e.to_string())?,
                )
                .ok_or("a debug entry's offset overflows")?;
            let data_size = read_u32(bytes, entry.checked_add(16).ok_or("overflow")?)?;
            let data_offset = read_u32(bytes, entry.checked_add(24).ok_or("overflow")?)?;
            if data_size != 0 && data_offset != 0 {
                zero(
                    bytes,
                    usize::try_from(data_offset).map_err(|e| e.to_string())?,
                    usize::try_from(data_size).map_err(|e| e.to_string())?,
                )?;
            }
            zero(bytes, entry, DEBUG_ENTRY as usize)?;
            zeroed = zeroed.checked_add(1).ok_or("overflow")?;
        }
    }
    zero(bytes, slot, 8)?;
    Ok(zeroed)
}

/// Zero the base relocation blocks and their slot, mark the image's
/// relocations stripped and clear its ASLR flags; the bytes zeroed.
fn strip_relocations(headers: &Headers, bytes: &mut [u8]) -> Result<usize, String> {
    let mut zeroed = 0usize;
    if let Some(slot) = headers.directory_slot(DIR_BASERELOC) {
        let rva = read_u32(bytes, slot)?;
        let size = read_u32(bytes, slot.checked_add(4).ok_or("overflow")?)?;
        if rva != 0 && size != 0 {
            let at = headers.file_offset(rva, size).ok_or_else(|| {
                format!("the relocation blocks at {rva:#x} (+{size:#x}) are not in the file")
            })?;
            zeroed = usize::try_from(size).map_err(|e| e.to_string())?;
            zero(bytes, at, zeroed)?;
        }
        zero(bytes, slot, 8)?;
    }
    let file = read_u16(bytes, headers.file_characteristics)?;
    write_u16(
        bytes,
        headers.file_characteristics,
        file | IMAGE_FILE_RELOCS_STRIPPED,
    )?;
    let dll = read_u16(bytes, headers.dll_characteristics)?;
    write_u16(
        bytes,
        headers.dll_characteristics,
        dll & !(DLL_DYNAMIC_BASE | DLL_HIGH_ENTROPY_VA),
    )?;
    Ok(zeroed)
}

/// The neutral body of the `n`-th distinct name, `len` characters: `n` in
/// base 26 (`A`..`Z`), right-aligned, padded on the left with `Q`. `None`
/// when `n` does not fit in `len` characters.
pub fn neutral_body(n: usize, len: usize) -> Option<String> {
    let mut digits = Vec::new();
    let mut rest = n;
    loop {
        let digit = u8::try_from(rest % 26).ok()?;
        digits.push(char::from(b'A'.checked_add(digit)?));
        rest /= 26;
        if rest == 0 {
            break;
        }
    }
    if digits.len() > len {
        return None;
    }
    let mut body: String = std::iter::repeat_n('Q', len - digits.len()).collect();
    body.extend(digits.into_iter().rev());
    Some(body)
}

/// The length of a descriptor name's kind prefix (`.?AV`, `.?AU`, `.?AT`,
/// `.?AW4`), if `name` starts with one.
fn descriptor_prefix(name: &[u8]) -> Option<usize> {
    match name {
        [b'.', b'?', b'A', b'V' | b'U' | b'T', ..] => Some(4),
        [b'.', b'?', b'A', b'W', b'4', ..] => Some(5),
        _ => None,
    }
}

/// Overwrite every descriptor name in the image's non-executable sections
/// with its neutral name; the (original, neutral) pairs. A descriptor is a
/// `.?A` name at a pointer-aligned RVA, printable up to a NUL within
/// [`MAX_DESCRIPTOR_NAME`], ending in `@@`, whose `spare` word (the pointer
/// before the name) is zero in the file.
fn neutral_names(
    headers: &Headers,
    bytes: &mut [u8],
    budget: &mut Budget,
    descriptors: &mut usize,
) -> Result<Vec<(String, String)>, String> {
    let mut renamed: Vec<(String, String)> = Vec::new();
    for section in &headers.sections {
        if section.characteristics & SCN_MEM_EXECUTE != 0 {
            continue;
        }
        let start = usize::try_from(section.raw_offset).map_err(|e| e.to_string())?;
        let len = usize::try_from(
            section
                .raw_size
                .min(section.virtual_size.max(section.raw_size)),
        )
        .map_err(|e| e.to_string())?;
        let end = start
            .checked_add(len)
            .ok_or("a section's end overflows")?
            .min(bytes.len());
        let mut at = start;
        while at < end {
            budget.charge(1, "the descriptor search")?;
            let here = at;
            at = at.checked_add(1).ok_or("overflow")?;
            let Some(prefix) = descriptor_prefix(&bytes[here..end]) else {
                continue;
            };
            let rva = u32::try_from(here - start)
                .ok()
                .and_then(|d| section.rva.checked_add(d))
                .ok_or("an RVA overflows")?;
            if usize::try_from(rva).map_err(|e| e.to_string())? % headers.ptr != 0 {
                continue;
            }
            let Some(spare_at) = here.checked_sub(headers.ptr).filter(|s| *s >= start) else {
                continue;
            };
            if bytes[spare_at..here].iter().any(|b| *b != 0) {
                continue;
            }
            let window = &bytes[here..end.min(here.saturating_add(MAX_DESCRIPTOR_NAME))];
            let Some(nul) = window.iter().position(|b| *b == 0) else {
                continue;
            };
            let name = &window[..nul];
            if !name.ends_with(b"@@")
                || name.len() < prefix + 3
                || !name.iter().all(|b| (0x21..=0x7e).contains(b))
            {
                continue;
            }
            let original = String::from_utf8_lossy(name).into_owned();
            let body_len = name.len() - prefix - 2;
            let neutral = match renamed.iter().find(|(o, _)| *o == original) {
                Some((_, n)) => n.clone(),
                None => {
                    let distinct = renamed.len();
                    let body = neutral_body(distinct, body_len).ok_or_else(|| {
                        format!("the descriptor name `{original}` is too short for a distinct neutral name (the {distinct}th); refused")
                    })?;
                    let neutral = format!("{}{body}@@", String::from_utf8_lossy(&name[..prefix]));
                    renamed.push((original, neutral.clone()));
                    neutral
                }
            };
            let target = here.checked_add(name.len()).ok_or("overflow")?;
            bytes[here..target].copy_from_slice(neutral.as_bytes());
            *descriptors = descriptors.checked_add(1).ok_or("overflow")?;
            at = target;
        }
    }
    Ok(renamed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_neutral_body_is_distinct_and_of_its_length() {
        assert_eq!(neutral_body(0, 3).as_deref(), Some("QQA"));
        assert_eq!(neutral_body(27, 3).as_deref(), Some("QBB"));
        assert_eq!(neutral_body(26, 1), None);
        assert_eq!(neutral_body(25, 1).as_deref(), Some("Z"));
    }
}
