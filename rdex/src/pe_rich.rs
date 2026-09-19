//! The Rich header — the undocumented toolchain record Microsoft's linker
//! writes between the DOS stub and the PE signature — read as the file
//! stores it, with its checksum verified.
//!
//! # The layout, stated once here and a second time in the tests
//!
//! Between the end of the DOS stub and `e_lfanew` the linker writes, all as
//! little-endian `u32`s, every one XOR-masked with a key `K`:
//!
//! ```text
//!   "DanS" ^ K,  0 ^ K,  0 ^ K,  0 ^ K        the start marker and three
//!                                            masked zeros of padding
//!   (comp_id ^ K, count ^ K) × N              one pair per tool that
//!                                            contributed objects
//!   "Rich",  K                                the end marker, unmasked,
//!                                            and the key in the clear
//! ```
//!
//! `comp_id` is `(tool_id << 16) | build` — the product id (a compiler,
//! assembler, linker, resource compiler, an import library, …) and the
//! toolset's build number; `count` is how many objects that tool produced.
//! `K` is not random: it is a checksum over the DOS header and stub with
//! `e_lfanew` zeroed, plus the entries, which is what makes a Rich header
//! *verifiable*. The rule, as every published decoder (Pistelli 2010,
//! `pefile`, `dumpbin /headers`' silent check) states it:
//!
//! ```text
//!   sum = offset_of_DanS
//!   for i in 0 .. offset_of_DanS:                 // the DOS header + stub
//!       if 0x3C <= i < 0x40: continue             // e_lfanew is zeroed
//!       sum += rol32(dos[i], i % 32)
//!   for (comp_id, count) in entries:
//!       sum += rol32(comp_id, count % 32)
//!   K == sum
//! ```
//!
//! A key that does not equal the sum is the finding the consumer asked for
//! (item 7): a Rich header that was erased, forged or moved by a packer or
//! by an editor that rewrote the stub. It is reported as
//! [`RichHeader::checksum_ok`]` == false`, not refused — the entries are
//! still what the file says, and *that they do not add up* is the fact.
//!
//! # What is and is not an answer
//!
//! [`read_rich_header`] is `None` when the file has no Rich header: no
//! `Rich` marker followed by a key whose masked `DanS` block precedes it.
//! A `Rich` string that turns up in a DOS stub without a matching `DanS`
//! delimits nothing and is not a header. Only the region between the DOS
//! header and `e_lfanew` is looked at, and at most
//! [`MAX_RICH_HEADER_SCAN`] bytes of it: the linker writes the block at
//! `0x80` and no shipped image has a stub anywhere near that ceiling, so a
//! file whose `e_lfanew` sits megabytes in is not walked for a marker.
//!
//! # The oracle
//!
//! There is no host API for the Rich header; `tests/pe_provenance_test.rs`
//! carries an independent decoder and checksum written from the layout
//! above, and `tests/pe_provenance_host_oracle.rs` compares key, entries
//! and hash with `pefile`'s `parse_rich_header` / `get_rich_header_hash`
//! (the reference implementation of the `richprint`/VirusTotal convention)
//! on every System32 sample where the host has `pefile`, and requires
//! `checksum_ok` on every Microsoft-signed one.

use md5::{Digest, Md5};

use crate::limits::{MAX_RICH_ENTRIES, MAX_RICH_HEADER_SCAN};

/// `"DanS"` as a little-endian `u32`.
const DANS: u32 = 0x536E_6144;
/// `"Rich"` as a little-endian `u32`.
const RICH: u32 = 0x6863_6952;
/// The end of the DOS header: the first byte a Rich header can occupy.
const DOS_HEADER_SIZE: usize = 0x40;
/// Where `e_lfanew` lives in the DOS header.
const E_LFANEW_OFFSET: usize = 0x3C;

/// One `(comp_id, count)` pair of the Rich header, unmasked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RichEntry {
    /// The product id: the high half of `comp_id`. `0x5D`–`0x5F` are a
    /// C compiler, C++ compiler and assembler of the 14.x era, `0x92`–`0x93`
    /// import libraries, `0x100`-and-up the VS 2017+ toolsets; the table is
    /// community-maintained and is not reproduced here.
    pub tool_id: u16,
    /// The toolset build number: the low half of `comp_id`.
    pub build: u16,
    /// How many objects that tool contributed.
    pub count: u32,
}

impl RichEntry {
    /// `(tool_id << 16) | build`, the `comp_id` as the file stores it.
    pub fn comp_id(&self) -> u32 {
        (u32::from(self.tool_id) << 16) | u32::from(self.build)
    }
}

/// A Rich header as read from a file.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct RichHeader {
    /// The entries in file order.
    pub entries: Vec<RichEntry>,
    /// The key the block was masked with, read in the clear after `Rich`.
    pub xor_key: u32,
    /// The key the checksum rule says the block *should* carry. Equal to
    /// [`xor_key`](Self::xor_key) on an untouched header.
    pub expected_key: u32,
    /// Whether [`xor_key`](Self::xor_key) equals
    /// [`expected_key`](Self::expected_key): `false` is the erased-or-forged
    /// finding.
    pub checksum_ok: bool,
    /// File offset of the masked `DanS` marker.
    pub offset: u64,
    /// Length of the block from `DanS` to the end of the key after `Rich`.
    pub length: u64,
}

/// Read the Rich header of `file`, or `None` when it has none.
///
/// `file` is the **file's** bytes (the block is never mapped past the
/// headers, but `PeImage::image()` holds the headers too, so either works;
/// the file is the honest source). The DOS header must be present — `MZ`
/// and an `e_lfanew` — and nothing else about the file is required: a
/// truncated PE with an intact stub still has its Rich header.
///
/// A malformed key or a block whose pairs do not add up is `Some` with
/// [`RichHeader::checksum_ok`] `false`; the module doc says why that is a
/// finding and not a refusal. The one shape reported as `None` rather than
/// as a broken header is a `Rich` marker with no masked `DanS` before it:
/// without the start marker there is no block to read.
pub fn read_rich_header(file: &[u8]) -> Option<RichHeader> {
    let window = rich_window(file)?;
    let (dans, rich, key) = locate(window)?;

    // The pairs between the 16-byte start block and `Rich`. A body that is
    // not a whole number of pairs is read to the last whole pair; the half
    // pair is neither an entry nor in the checksum, which covers the DOS
    // head and the whole pairs only, so such a block still verifies
    // (`pe_provenance_test.rs` pins it; fix round 1, L2 corrected the first
    // draft of this comment, which claimed the opposite).
    let body = &window[dans + 16..rich];
    let pair_count = (body.len() / 8).min(MAX_RICH_ENTRIES);
    let mut entries = Vec::with_capacity(pair_count);
    for pair in body.as_chunks::<8>().0.iter().take(pair_count) {
        let comp_id = u32_at(pair, 0) ^ key;
        let count = u32_at(pair, 4) ^ key;
        entries.push(RichEntry {
            tool_id: (comp_id >> 16) as u16,
            build: (comp_id & 0xFFFF) as u16,
            count,
        });
    }

    let expected_key = checksum(&window[..dans], &entries);
    Some(RichHeader {
        checksum_ok: expected_key == key,
        entries,
        xor_key: key,
        expected_key,
        offset: dans as u64,
        length: (rich + 8 - dans) as u64,
    })
}

/// The MD5 of the Rich header in the clear — the `richprint` / `pefile`
/// `get_rich_header_hash` convention: every `u32` from the `DanS` marker
/// up to (not including) `Rich`, unmasked with the key, hashed as bytes.
/// `None` when the file has no Rich header.
///
/// The convention hashes the *cleartext*, so two images built by the same
/// toolset from the same object mix hash alike whatever their stubs and
/// keys, which is what makes it a family identifier rather than a file
/// identifier. `pefile` takes the block from file offset `0x80`, where the
/// Microsoft linker always writes `DanS`; this takes it from wherever `DanS`
/// is, which is the same bytes on every linker-produced image and the right
/// bytes on one whose stub is a different length. The host oracle compares
/// the two on the System32 sample. Every pair in the window is hashed —
/// `read_rich_header` lists at most [`MAX_RICH_ENTRIES`] of them — so on a
/// hand-built stub with more the hash covers entries the header does not
/// list, as pefile's does; both are bounded by [`MAX_RICH_HEADER_SCAN`].
pub fn rich_hash(file: &[u8]) -> Option<[u8; 16]> {
    let window = rich_window(file)?;
    let (dans, rich, key) = locate(window)?;
    let mut hasher = Md5::new();
    for word in window[dans..rich].as_chunks::<4>().0 {
        hasher.update((u32_at(word, 0) ^ key).to_le_bytes());
    }
    Some(hasher.finalize().into())
}

/// The bytes a Rich header can occupy: from the end of the DOS header to
/// `e_lfanew` (or the end of the file, whichever is first), capped at
/// [`MAX_RICH_HEADER_SCAN`]. `None` for a file without a DOS header.
fn rich_window(file: &[u8]) -> Option<&[u8]> {
    if file.len() < DOS_HEADER_SIZE || &file[..2] != b"MZ" {
        return None;
    }
    let e_lfanew = u32_at(file, E_LFANEW_OFFSET) as usize;
    let end = e_lfanew.min(file.len()).min(MAX_RICH_HEADER_SCAN);
    (end > DOS_HEADER_SIZE).then(|| &file[..end])
}

/// `(offset of DanS, offset of Rich, key)` inside `window`, or `None`.
///
/// `Rich` is looked for from the **end** of the window backwards, at 4-byte
/// steps: the block is the last thing before the PE signature, so the first
/// marker found that way is the real one even when the stub's text happens
/// to contain the four letters. `DanS ^ key` followed by three masked zeros
/// is then looked for backwards from `Rich`.
fn locate(window: &[u8]) -> Option<(usize, usize, u32)> {
    let mut rich = window.len().saturating_sub(8) & !3;
    while rich >= DOS_HEADER_SIZE + 16 {
        if u32_at(window, rich) == RICH {
            let key = u32_at(window, rich + 4);
            let mut dans = rich - 16;
            loop {
                if u32_at(window, dans) == DANS ^ key
                    && u32_at(window, dans + 4) == key
                    && u32_at(window, dans + 8) == key
                    && u32_at(window, dans + 12) == key
                {
                    return Some((dans, rich, key));
                }
                if dans < DOS_HEADER_SIZE + 4 {
                    break;
                }
                dans -= 4;
            }
        }
        if rich < 4 {
            break;
        }
        rich -= 4;
    }
    None
}

/// The checksum rule from the module doc: `head` is the file from offset 0
/// to the `DanS` marker.
fn checksum(head: &[u8], entries: &[RichEntry]) -> u32 {
    let mut sum = head.len() as u32;
    for (i, &byte) in head.iter().enumerate() {
        if (E_LFANEW_OFFSET..E_LFANEW_OFFSET + 4).contains(&i) {
            continue;
        }
        sum = sum.wrapping_add(u32::from(byte).rotate_left((i % 32) as u32));
    }
    for entry in entries {
        sum = sum.wrapping_add(entry.comp_id().rotate_left(entry.count % 32));
    }
    sum
}

fn u32_at(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_file_without_a_dos_header_has_no_rich_header() {
        assert_eq!(read_rich_header(b""), None);
        assert_eq!(read_rich_header(&[0u8; 0x40]), None);
        assert_eq!(rich_hash(&[0u8; 0x80]), None);
    }

    #[test]
    fn a_rich_marker_without_dans_is_not_a_header() {
        let mut file = vec![0u8; 0x100];
        file[..2].copy_from_slice(b"MZ");
        file[E_LFANEW_OFFSET..E_LFANEW_OFFSET + 4].copy_from_slice(&0x100u32.to_le_bytes());
        file[0x90..0x94].copy_from_slice(b"Rich");
        file[0x94..0x98].copy_from_slice(&0x1234_5678u32.to_le_bytes());
        assert_eq!(read_rich_header(&file), None);
    }

    #[test]
    fn comp_id_round_trips() {
        let entry = RichEntry {
            tool_id: 0x104,
            build: 0x8FD3,
            count: 7,
        };
        assert_eq!(entry.comp_id(), 0x0104_8FD3);
    }

    #[test]
    #[cfg(windows)]
    fn kernel32_carries_a_rich_header_that_verifies() {
        let file =
            std::fs::read(r"C:\Windows\System32\kernel32.dll").expect("kernel32.dll readable");
        let rich = read_rich_header(&file).expect("a Microsoft-linked image has a Rich header");
        assert!(rich.checksum_ok, "{rich:?}");
        assert!(!rich.entries.is_empty());
        assert_eq!(rich.offset, 0x80, "the linker writes DanS at 0x80");
        assert!(rich_hash(&file).is_some());
    }
}
