//! First-class walk of the PE debug directory — `IMAGE_DIRECTORY_ENTRY_DEBUG`,
//! the array of `IMAGE_DEBUG_DIRECTORY` entries a linker leaves behind to say
//! which PDB matches the image, how it was optimised, and which of the
//! compiler's features it was built with.
//!
//! [`read_pe_debug_directory`] reads it out of a [`PeImage`] (RVA == offset
//! into [`PeImage::image`]); [`read_pe_debug_directory_from_memory`] is the
//! same walk over a module mapped in guest memory, through the one PE header
//! walk this crate makes over guest memory
//! ([`crate::pe_image::mapped_headers`]). Both return **every** entry, with
//! the payload each entry's `AddressOfRawData` names decoded by type:
//!
//! | `Type` | value | payload |
//! |---|---|---|
//! | `IMAGE_DEBUG_TYPE_CODEVIEW` | 2 | [`DebugPayload::CodeView`] — the `RSDS` record: GUID, age, PDB path — the [`PdbInfo`] `PeSymbolizer` reports; any other CodeView signature (`NB10`) stays raw |
//! | `IMAGE_DEBUG_TYPE_VC_FEATURE` | 12 | [`DebugPayload::VcFeature`] — the five counts (`Pre-VC++ 11.00`, `C/C++`, `/GS`, `/sdl`, `guardN`) |
//! | `IMAGE_DEBUG_TYPE_POGO` | 13 | [`DebugPayload::Pogo`] — `(rva, size, name)` per section the linker laid out, the signature dropped |
//! | `IMAGE_DEBUG_TYPE_REPRO` | 16 | [`DebugPayload::Repro`] — the reproducible-build hash the payload's leading length names |
//! | `IMAGE_DEBUG_TYPE_EX_DLLCHARACTERISTICS` | 20 | [`DebugPayload::ExDllCharacteristics`] — `IMAGE_DLLCHARACTERISTICS_EX_*` bits (CET compat, …) |
//! | anything else, or a payload of the wrong shape | | [`DebugPayload::Other`], the bytes as they are |
//!
//! Consumer: VectRE (`rdex-requests-2026-09-18` item 6) matches a sidecar PDB
//! to an image by GUID and age rather than by file name, and prints the
//! "PDB File Name" line of a listing header; until hardening wave 5 task 7
//! the `RSDS` reader lived inside `PeSymbolizer`, private, and read nothing
//! else. `PeSymbolizer` now calls [`read_pe_debug_directory_from_memory`] —
//! one reader, so the two cannot disagree — and
//! `tests/pe_symbolizer_host_oracle.rs` compares every entry with the host's
//! `ImageDirectoryEntryToDataEx(IMAGE_DIRECTORY_ENTRY_DEBUG)` on the four
//! reference DLLs.
//!
//! # Ceilings, named
//!
//! Every number here came out of a file or a guest's memory. The directory
//! is a whole number of 28-byte entries or it is refused; at most
//! [`MAX_DEBUG_ENTRIES`] of them (a linker emits under ten); a payload is at
//! most [`MAX_DEBUG_PAYLOAD_SIZE`] bytes (an `RSDS` record is a path; a POGO
//! table is a few hundred bytes) and must lie inside the image; a payload
//! whose `AddressOfRawData` is zero — one the file holds but the loader does
//! not map — is returned as an empty [`DebugPayload::Other`] with its
//! `file_offset` beside it, which is where it is. Each refusal names the
//! number and the entry.

use anyhow::{Context, Result, bail};
use object::pe;
use remu64::memory::MemoryTrait;

use crate::pe_image::{PeImage, directory_slot, mapped_headers};

/// `sizeof(IMAGE_DEBUG_DIRECTORY)`.
const DEBUG_DIRECTORY_ENTRY_SIZE: usize = 28;

/// The most `IMAGE_DEBUG_DIRECTORY` entries a reader will read. A modern
/// linker emits between two and seven (`CODEVIEW`, `VC_FEATURE`, `POGO`,
/// `ILTCG`, `MPX`, `REPRO`, `EX_DLLCHARACTERISTICS`); the four reference
/// DLLs carry at most six. A directory declaring more is refused naming the
/// count.
pub const MAX_DEBUG_ENTRIES: usize = 64;

/// The largest debug payload a reader will allocate for: 64 KiB. An `RSDS`
/// record is 24 bytes and a path; a POGO table is one line per section. A
/// payload declaring more is refused naming the size and the entry.
pub const MAX_DEBUG_PAYLOAD_SIZE: u32 = 64 * 1024;

/// `IMAGE_DEBUG_TYPE_CODEVIEW`.
pub const IMAGE_DEBUG_TYPE_CODEVIEW: u32 = 2;
/// `IMAGE_DEBUG_TYPE_VC_FEATURE`.
pub const IMAGE_DEBUG_TYPE_VC_FEATURE: u32 = 12;
/// `IMAGE_DEBUG_TYPE_POGO`.
pub const IMAGE_DEBUG_TYPE_POGO: u32 = 13;
/// `IMAGE_DEBUG_TYPE_REPRO`.
pub const IMAGE_DEBUG_TYPE_REPRO: u32 = 16;
/// `IMAGE_DEBUG_TYPE_EX_DLLCHARACTERISTICS`.
pub const IMAGE_DEBUG_TYPE_EX_DLLCHARACTERISTICS: u32 = 20;

/// The `RSDS` debug-directory record identifying the PDB that matches an
/// image.
///
/// The three fields together are the symbol-server lookup key: a PDB is
/// accepted for an image only if the GUID *and* the age both match, which is
/// what stops a rebuild's symbols being applied to an older binary.
///
/// Read by [`read_pe_debug_directory`] and its memory sibling as
/// [`DebugPayload::CodeView`]; reported by `PeSymbolizer::get_pdb_info`
/// from the same reader.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PdbInfo {
    /// The build's signature GUID, in the byte order the debug directory
    /// stores it — not the mixed-endian text form a symbol-server path uses.
    pub guid: [u8; 16],
    /// The rebuild counter. Bumped on every incremental link, so it
    /// distinguishes two PDBs that share a GUID.
    pub age: u32,
    /// The PDB path as the linker recorded it, which is a path on the *build*
    /// machine and usually does not exist locally.
    pub filename: String,
}

/// What one debug directory entry's payload decodes to, by its `Type`.
///
/// `#[non_exhaustive]`: hardening wave 6 adds `NotRead { size, reason }` —
/// an entry whose payload the reader could not read (over the cap, past the
/// image, on a page a dump did not capture) reported by name beside the
/// entries it could — so a `match` in a consumer carries a wildcard arm
/// from the start and that addition is not a breaking change.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum DebugPayload {
    /// `IMAGE_DEBUG_TYPE_CODEVIEW` with an `RSDS` signature: the PDB key.
    CodeView(PdbInfo),
    /// `IMAGE_DEBUG_TYPE_POGO`: `(rva, size, name)` for every range the
    /// linker's profile-guided layout recorded, in payload order. The
    /// leading signature (`LTCG`, `PGI`, `PGU`, …) is not kept.
    Pogo(Vec<(u32, u32, String)>),
    /// `IMAGE_DEBUG_TYPE_REPRO`: the reproducible-build hash — the bytes the
    /// payload's leading `u32` length names.
    Repro(Vec<u8>),
    /// `IMAGE_DEBUG_TYPE_VC_FEATURE`: the five counts as `link /verbose`
    /// prints them — `Pre-VC++ 11.00`, `C/C++`, `/GS`, `/sdl`, `guardN`.
    VcFeature([u32; 5]),
    /// `IMAGE_DEBUG_TYPE_EX_DLLCHARACTERISTICS`: the
    /// `IMAGE_DLLCHARACTERISTICS_EX_*` bits.
    ExDllCharacteristics(u32),
    /// Any other type, or a payload of one of the types above whose shape is
    /// not what that type promises (a CodeView record that is not `RSDS`, a
    /// `VC_FEATURE` that is not twenty bytes): the raw bytes, at most
    /// [`MAX_DEBUG_PAYLOAD_SIZE`] of them. Empty when the entry names no
    /// mapped payload (`AddressOfRawData == 0`).
    Other(Vec<u8>),
}

/// One `IMAGE_DEBUG_DIRECTORY` entry, with its payload decoded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DebugEntry {
    /// `Type`: one of the `IMAGE_DEBUG_TYPE_*` values.
    pub kind: u32,
    /// `AddressOfRawData`: where the payload is in the mapped image, or zero
    /// when the payload is only in the file.
    pub rva: u32,
    /// `PointerToRawData`: where the payload is in the file.
    pub file_offset: u32,
    /// `SizeOfData`: the payload's length in bytes.
    pub size: u32,
    /// `TimeDateStamp`, as the linker wrote it — on a reproducible build a
    /// hash rather than a time.
    pub time_date_stamp: u32,
    /// The payload, decoded by `kind`.
    pub payload: DebugPayload,
}

/// The debug directory of `image`, every entry with its payload decoded.
///
/// An image with no debug directory is an empty `Vec`. A directory that is
/// present but not a whole number of entries, declares more than
/// [`MAX_DEBUG_ENTRIES`], runs past the image, or names a payload larger
/// than [`MAX_DEBUG_PAYLOAD_SIZE`] or outside the image, is an error naming
/// the entry and the number — never a shorter list.
pub fn read_pe_debug_directory(image: &PeImage) -> Result<Vec<DebugEntry>> {
    let Some((directory_rva, directory_size)) =
        image.data_directory(pe::IMAGE_DIRECTORY_ENTRY_DEBUG)
    else {
        return Ok(Vec::new());
    };
    let bytes = image.image();
    let size_of_image = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
    let read = |rva: u32, buffer: &mut [u8]| -> Result<()> {
        let start = rva as usize;
        let end = start
            .checked_add(buffer.len())
            .filter(|&end| end <= bytes.len());
        let Some(end) = end else {
            bail!(
                "{} bytes at RVA {rva:#x} run past the mapped image ({:#x} bytes)",
                buffer.len(),
                bytes.len()
            );
        };
        buffer.copy_from_slice(&bytes[start..end]);
        Ok(())
    };
    read_directory(
        &read,
        "this image",
        directory_rva,
        directory_size,
        size_of_image,
        None,
    )
}

/// The debug directory of the module **mapped in guest memory** at `base` —
/// [`read_pe_debug_directory`] for a module in a dump or in an engine.
///
/// The headers are [`crate::pe_image::mapped_headers`]'s, so headers that
/// are not a PE's, or that the memory does not hold, are that walk's error;
/// a module declaring no debug directory is an empty `Vec`; and every
/// payload is bounded to the image's `SizeOfImage` and to
/// [`MAX_DEBUG_PAYLOAD_SIZE`] before it is allocated. A payload the memory
/// does not hold — pages a dump did not capture — is an error naming the
/// range, never a shorter list.
pub fn read_pe_debug_directory_from_memory(
    memory: &dyn MemoryTrait,
    base: u64,
) -> Result<Vec<DebugEntry>> {
    let headers = mapped_headers(memory, base)?;
    let Some((directory_rva, directory_size)) =
        directory_slot(memory, base, &headers, pe::IMAGE_DIRECTORY_ENTRY_DEBUG)?
    else {
        return Ok(Vec::new());
    };
    if directory_rva == 0 || directory_size == 0 {
        return Ok(Vec::new());
    }
    let read = |rva: u32, buffer: &mut [u8]| -> Result<()> {
        let address = base
            .checked_add(u64::from(rva))
            .ok_or_else(|| anyhow::anyhow!("RVA {rva:#x} does not fit above the base {base:#x}"))?;
        memory.read(address, buffer).with_context(|| {
            format!(
                "reading {} bytes at RVA {rva:#x} ({address:#x}) of the module mapped at {base:#x}",
                buffer.len()
            )
        })
    };
    read_directory(
        &read,
        &format!("the module mapped at {base:#x}"),
        directory_rva,
        directory_size,
        headers.size_of_image,
        None,
    )
}

/// The `RSDS` record of the module mapped at `base`, and nothing else: the
/// debug directory is walked, but only `IMAGE_DEBUG_TYPE_CODEVIEW` payloads
/// are read and decoded. What `PeSymbolizer::get_pdb_info` calls.
///
/// Crate-private on purpose. The public readers are all-or-nothing — one
/// entry whose payload is over [`MAX_DEBUG_PAYLOAD_SIZE`], outside the image
/// or on a page a dump did not capture refuses the whole directory by name,
/// which is item 24's contract ("a full result or a named refusal"). The
/// symbolizer wants one record and must not be denied it by an unrelated
/// 80 KiB `FPO` table or an uncaptured `POGO` page (task-7 review, M1), so it
/// asks through this filter, which never touches the other payloads. A
/// consumer that wants the same leniency for the PDB key alone uses
/// `PeSymbolizer::get_pdb_info`; wave 6 adds a `DebugPayload::NotRead { size,
/// reason }` variant so the public reader can say which entry it could not
/// read instead of refusing.
pub(crate) fn read_codeview_from_memory(
    memory: &dyn MemoryTrait,
    base: u64,
) -> Result<Option<PdbInfo>> {
    let headers = mapped_headers(memory, base)?;
    let Some((directory_rva, directory_size)) =
        directory_slot(memory, base, &headers, pe::IMAGE_DIRECTORY_ENTRY_DEBUG)?
    else {
        return Ok(None);
    };
    if directory_rva == 0 || directory_size == 0 {
        return Ok(None);
    }
    let read = |rva: u32, buffer: &mut [u8]| -> Result<()> {
        let address = base
            .checked_add(u64::from(rva))
            .ok_or_else(|| anyhow::anyhow!("RVA {rva:#x} does not fit above the base {base:#x}"))?;
        memory.read(address, buffer).with_context(|| {
            format!(
                "reading {} bytes at RVA {rva:#x} ({address:#x}) of the module mapped at {base:#x}",
                buffer.len()
            )
        })
    };
    let entries = read_directory(
        &read,
        &format!("the module mapped at {base:#x}"),
        directory_rva,
        directory_size,
        headers.size_of_image,
        Some(IMAGE_DEBUG_TYPE_CODEVIEW),
    )?;
    Ok(entries.into_iter().find_map(|entry| match entry.payload {
        DebugPayload::CodeView(info) => Some(info),
        _ => None,
    }))
}

/// The walk both readers share, over a `read(rva, buffer)` that is either a
/// slice copy or a guest-memory read. `size_of_image` bounds every range
/// before it is read; `who` names the image in every refusal. With
/// `only_kind` set, the payload of an entry of any other type is neither
/// bounded nor read — the entry comes back with an empty
/// [`DebugPayload::Other`] — so a refusal can only be about the kind asked
/// for (see [`read_codeview_from_memory`]).
fn read_directory(
    read: &dyn Fn(u32, &mut [u8]) -> Result<()>,
    who: &str,
    directory_rva: u32,
    directory_size: u32,
    size_of_image: u32,
    only_kind: Option<u32>,
) -> Result<Vec<DebugEntry>> {
    let entry_size = u32::try_from(DEBUG_DIRECTORY_ENTRY_SIZE).expect("28 fits");
    if !directory_size.is_multiple_of(entry_size) {
        bail!(
            "the debug directory of {who} at RVA {directory_rva:#x} declares size {directory_size:#x}, which is not a multiple of the 28-byte IMAGE_DEBUG_DIRECTORY"
        );
    }
    let count = directory_size / entry_size;
    if count as usize > MAX_DEBUG_ENTRIES {
        bail!(
            "the debug directory of {who} at RVA {directory_rva:#x} declares {count} entries, above the {MAX_DEBUG_ENTRIES} this reader will read (pe_debug::MAX_DEBUG_ENTRIES)"
        );
    }
    check_inside(
        who,
        "the debug directory",
        directory_rva,
        directory_size,
        size_of_image,
    )?;

    let mut entries = Vec::with_capacity(count as usize);
    for index in 0..count {
        let entry_rva = directory_rva + index * entry_size;
        let mut raw = [0u8; DEBUG_DIRECTORY_ENTRY_SIZE];
        read(entry_rva, &mut raw)
            .with_context(|| format!("reading debug directory entry {index} of {who}"))?;
        let field =
            |at: usize| u32::from_le_bytes([raw[at], raw[at + 1], raw[at + 2], raw[at + 3]]);
        let time_date_stamp = field(4);
        let kind = field(12);
        let size = field(16);
        let rva = field(20);
        let file_offset = field(24);

        let skipped = only_kind.is_some_and(|wanted| wanted != kind);
        let bytes = if rva == 0 || size == 0 || skipped {
            Vec::new()
        } else {
            if size > MAX_DEBUG_PAYLOAD_SIZE {
                bail!(
                    "debug directory entry {index} of {who} (type {kind}) declares a payload of {size:#x} bytes at RVA {rva:#x}, above the {MAX_DEBUG_PAYLOAD_SIZE:#x} this reader will allocate for (pe_debug::MAX_DEBUG_PAYLOAD_SIZE)"
                );
            }
            check_inside(
                who,
                &format!("the payload of debug directory entry {index} (type {kind})"),
                rva,
                size,
                size_of_image,
            )?;
            let mut bytes = vec![0u8; size as usize];
            read(rva, &mut bytes).with_context(|| {
                format!(
                    "reading the payload of debug directory entry {index} (type {kind}) of {who}"
                )
            })?;
            bytes
        };
        let payload = if rva == 0 || skipped {
            DebugPayload::Other(bytes)
        } else {
            decode_payload(kind, bytes)
        };
        entries.push(DebugEntry {
            kind,
            rva,
            file_offset,
            size,
            time_date_stamp,
            payload,
        });
    }
    Ok(entries)
}

/// `rva + size` must not overflow and must end inside `size_of_image`.
fn check_inside(who: &str, what: &str, rva: u32, size: u32, size_of_image: u32) -> Result<()> {
    let end = rva.checked_add(size).ok_or_else(|| {
        anyhow::anyhow!(
            "{what} of {who} declares RVA {rva:#x} and size {size:#x}, which overflow a 32-bit RVA"
        )
    })?;
    if end > size_of_image {
        bail!(
            "{what} of {who} declares RVA {rva:#x} and size {size:#x}, ending at RVA {end:#x} past the image's SizeOfImage {size_of_image:#x}"
        );
    }
    Ok(())
}

/// A payload, by the entry's type. A payload that is not the shape its type
/// promises is returned raw rather than refused: the entry is real and its
/// bytes are what they are, and a consumer that wants the PDB key does not
/// care that some other entry is odd.
fn decode_payload(kind: u32, bytes: Vec<u8>) -> DebugPayload {
    let u32_at = |at: usize| -> Option<u32> {
        let slice = bytes.get(at..at.checked_add(4)?)?;
        Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
    };
    match kind {
        IMAGE_DEBUG_TYPE_CODEVIEW if bytes.len() >= 24 && &bytes[..4] == b"RSDS" => {
            let mut guid = [0u8; 16];
            guid.copy_from_slice(&bytes[4..20]);
            let age = u32_at(20).expect("24 bytes hold offset 20");
            let path = &bytes[24..];
            let path = &path[..path.iter().position(|&b| b == 0).unwrap_or(path.len())];
            DebugPayload::CodeView(PdbInfo {
                guid,
                age,
                filename: String::from_utf8_lossy(path).into_owned(),
            })
        }
        IMAGE_DEBUG_TYPE_VC_FEATURE if bytes.len() == 20 => {
            let mut counts = [0u32; 5];
            for (index, count) in counts.iter_mut().enumerate() {
                *count = u32_at(index * 4).expect("20 bytes hold five u32s");
            }
            DebugPayload::VcFeature(counts)
        }
        IMAGE_DEBUG_TYPE_EX_DLLCHARACTERISTICS if bytes.len() == 4 => {
            DebugPayload::ExDllCharacteristics(u32_at(0).expect("four bytes"))
        }
        IMAGE_DEBUG_TYPE_REPRO => match u32_at(0) {
            Some(length) if bytes.len() >= 4 && bytes.len() - 4 == length as usize => {
                DebugPayload::Repro(bytes[4..].to_vec())
            }
            _ => DebugPayload::Other(bytes),
        },
        IMAGE_DEBUG_TYPE_POGO => match decode_pogo(&bytes) {
            Some(ranges) => DebugPayload::Pogo(ranges),
            None => DebugPayload::Other(bytes),
        },
        _ => DebugPayload::Other(bytes),
    }
}

/// A POGO payload: a `u32` signature, then `(rva: u32, size: u32, name:
/// NUL-terminated, padded to four)` until the bytes run out. `None` when an
/// entry is cut short — the table is then not one this reader can vouch for
/// and the caller keeps the bytes raw.
fn decode_pogo(bytes: &[u8]) -> Option<Vec<(u32, u32, String)>> {
    if bytes.len() < 4 {
        return None;
    }
    let mut ranges = Vec::new();
    let mut at = 4usize;
    while at < bytes.len() {
        let header = bytes.get(at..at.checked_add(8)?)?;
        let rva = u32::from_le_bytes([header[0], header[1], header[2], header[3]]);
        let size = u32::from_le_bytes([header[4], header[5], header[6], header[7]]);
        let name_start = at + 8;
        let name_end = name_start + bytes.get(name_start..)?.iter().position(|&b| b == 0)?;
        let name = String::from_utf8_lossy(&bytes[name_start..name_end]).into_owned();
        ranges.push((rva, size, name));
        at = name_end.checked_add(1)?.next_multiple_of(4);
    }
    Some(ranges)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rsds(guid: [u8; 16], age: u32, path: &str) -> Vec<u8> {
        let mut bytes = b"RSDS".to_vec();
        bytes.extend_from_slice(&guid);
        bytes.extend_from_slice(&age.to_le_bytes());
        bytes.extend_from_slice(path.as_bytes());
        bytes.push(0);
        bytes
    }

    #[test]
    fn an_rsds_record_decodes_to_its_guid_age_and_path() {
        let guid = [7u8; 16];
        let payload = decode_payload(IMAGE_DEBUG_TYPE_CODEVIEW, rsds(guid, 3, "D:\\a\\b.pdb"));
        assert_eq!(
            payload,
            DebugPayload::CodeView(PdbInfo {
                guid,
                age: 3,
                filename: "D:\\a\\b.pdb".into()
            })
        );
    }

    /// The age sits at offset 20, after the 16-byte GUID; the path from 24.
    #[test]
    fn the_age_is_the_fourth_word_not_the_first_of_the_guid() {
        let mut guid = [0u8; 16];
        guid[0..4].copy_from_slice(&0x1111_1111u32.to_le_bytes());
        let DebugPayload::CodeView(info) =
            decode_payload(IMAGE_DEBUG_TYPE_CODEVIEW, rsds(guid, 0x2222_2222, "x.pdb"))
        else {
            panic!("RSDS")
        };
        assert_eq!(info.age, 0x2222_2222);
        assert_eq!(info.guid, guid);
    }

    #[test]
    fn a_codeview_record_that_is_not_rsds_stays_raw() {
        let nb10 = b"NB10\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0".to_vec();
        assert_eq!(
            decode_payload(IMAGE_DEBUG_TYPE_CODEVIEW, nb10.clone()),
            DebugPayload::Other(nb10)
        );
        let short = b"RSDS\0\0".to_vec();
        assert_eq!(
            decode_payload(IMAGE_DEBUG_TYPE_CODEVIEW, short.clone()),
            DebugPayload::Other(short)
        );
    }

    #[test]
    fn a_pogo_table_decodes_range_by_range_with_names_padded_to_four() {
        let mut bytes = 0x4C54_4347u32.to_le_bytes().to_vec(); // "LTCG"
        bytes.extend_from_slice(&0x1000u32.to_le_bytes());
        bytes.extend_from_slice(&0x20u32.to_le_bytes());
        bytes.extend_from_slice(b".text$mn\0\0\0\0"); // 8 + 1 NUL, padded to 12
        bytes.extend_from_slice(&0x2000u32.to_le_bytes());
        bytes.extend_from_slice(&0x8u32.to_le_bytes());
        bytes.extend_from_slice(b".rdata\0\0"); // 6 + NUL, padded to 8
        assert_eq!(
            decode_payload(IMAGE_DEBUG_TYPE_POGO, bytes),
            DebugPayload::Pogo(vec![
                (0x1000, 0x20, ".text$mn".into()),
                (0x2000, 0x8, ".rdata".into())
            ])
        );
    }

    #[test]
    fn a_pogo_table_cut_inside_an_entry_stays_raw() {
        let mut bytes = 0x4C54_4347u32.to_le_bytes().to_vec();
        bytes.extend_from_slice(&0x1000u32.to_le_bytes());
        bytes.extend_from_slice(&0x20u32.to_le_bytes());
        bytes.extend_from_slice(b".text"); // no NUL
        assert_eq!(
            decode_payload(IMAGE_DEBUG_TYPE_POGO, bytes.clone()),
            DebugPayload::Other(bytes)
        );
    }

    #[test]
    fn the_small_fixed_payloads_decode_only_at_their_exact_size() {
        let mut vc = Vec::new();
        for value in [1u32, 2, 3, 4, 5] {
            vc.extend_from_slice(&value.to_le_bytes());
        }
        assert_eq!(
            decode_payload(IMAGE_DEBUG_TYPE_VC_FEATURE, vc.clone()),
            DebugPayload::VcFeature([1, 2, 3, 4, 5])
        );
        vc.push(0);
        assert_eq!(
            decode_payload(IMAGE_DEBUG_TYPE_VC_FEATURE, vc.clone()),
            DebugPayload::Other(vc)
        );
        assert_eq!(
            decode_payload(IMAGE_DEBUG_TYPE_EX_DLLCHARACTERISTICS, vec![0x81, 0, 0, 0]),
            DebugPayload::ExDllCharacteristics(0x81)
        );
        let mut repro = 3u32.to_le_bytes().to_vec();
        repro.extend_from_slice(&[9, 8, 7]);
        assert_eq!(
            decode_payload(IMAGE_DEBUG_TYPE_REPRO, repro),
            DebugPayload::Repro(vec![9, 8, 7])
        );
        let mut repro = 4u32.to_le_bytes().to_vec();
        repro.extend_from_slice(&[9, 8, 7]);
        assert_eq!(
            decode_payload(IMAGE_DEBUG_TYPE_REPRO, repro.clone()),
            DebugPayload::Other(repro)
        );
        assert_eq!(
            decode_payload(99, vec![1, 2]),
            DebugPayload::Other(vec![1, 2])
        );
    }
}
