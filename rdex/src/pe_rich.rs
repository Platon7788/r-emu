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
//! toolset's build number; `count` is how many objects that tool produced
//! (for `0x0001`, the imported functions: see [`RichToolKind`]).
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
    /// The product id: the high half of `comp_id`. The community-maintained
    /// table of every id is not reproduced here. [`RichEntry::kind`] names
    /// only the ids this host's own toolsets were seen to write, each proven
    /// by building one input of that kind (see [`RichToolKind`]); every other
    /// id is [`RichToolKind::Unknown`].
    pub tool_id: u16,
    /// The toolset build number: the low half of `comp_id`.
    pub build: u16,
    /// How many objects that tool contributed; for
    /// [`RichToolKind::ImportedFunctions`], how many imported functions.
    pub count: u32,
}

impl RichEntry {
    /// `(tool_id << 16) | build`, the `comp_id` as the file stores it.
    pub fn comp_id(&self) -> u32 {
        (u32::from(self.tool_id) << 16) | u32::from(self.build)
    }

    /// The kind of tool this entry counts, for the product ids a host probe
    /// proved; [`RichToolKind::Unknown`] for every other id.
    ///
    /// `0x0001` is [`RichToolKind::ImportedFunctions`] only at build 0, the
    /// one shape the probe saw; `0x0001` at any other build is `Unknown`.
    pub fn kind(&self) -> RichToolKind {
        match (self.tool_id, self.build) {
            (0x0001, 0) => RichToolKind::ImportedFunctions,
            (0x0101, _) => RichToolKind::ImportLibrary,
            (0x0102, _) => RichToolKind::Linker,
            (0x0103, _) => RichToolKind::Masm,
            (0x0104, _) => RichToolKind::CCompiler,
            (0x0105, _) => RichToolKind::CppCompiler,
            (0x00FF, _) => RichToolKind::ResourceConverter,
            _ => RichToolKind::Unknown,
        }
    }

    /// The MSVC toolset whose tool wrote this entry, when its build is one of
    /// the host-verified rows of this module's `MSVC_BUILDS` table; `None` for
    /// any other build.
    ///
    /// The answer is an exact lookup, never a range: build numbers are not
    /// monotonic across toolset minors (14.53 preview writes 36930, below
    /// 14.52's 37029), so a build between two known ones says nothing. An
    /// entry whose [`kind`](Self::kind) is [`RichToolKind::ImportedFunctions`]
    /// or [`RichToolKind::Unknown`] is `None` too: the rows were proven for
    /// the named tools, and a count or an unproven product id at a matching
    /// build is not evidence of a toolset.
    ///
    /// Most entries of a linked image answer `None` and should: the static
    /// CRT's objects were built by Microsoft at builds of their own (35207,
    /// 35721, 36815 on this host), and build 35222 is in every toolset.
    pub fn msvc_version(&self) -> Option<MsvcBuild> {
        match self.kind() {
            RichToolKind::ImportedFunctions | RichToolKind::Unknown => None,
            _ => MSVC_BUILDS
                .iter()
                .find(|row| row.build == self.build)
                .copied(),
        }
    }
}

/// What a Rich entry's product id names. Only the ids a host probe proved
/// are named; each variant's doc says what showed it (2026-12-02, toolset
/// 14.52, `cl` 19.52.37029, each input built alone and the new entry read).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub enum RichToolKind {
    /// `0x0001` at build 0: not a tool. Its count is the number of imported
    /// functions the linker resolved (one more import moved it from 87 to
    /// 88): the import table's count under `/OPT:NOREF`, and not less than
    /// it after `/OPT:REF` drops the unused ones, which leaves this count
    /// as it was.
    ImportedFunctions,
    /// `0x0101`: members of an import library; `lib /def` added three at
    /// `lib`'s build.
    ImportLibrary,
    /// `0x0102`: the linker, one entry at `link`'s build.
    Linker,
    /// `0x0103`: the MASM assembler; one `ml64` object added one.
    Masm,
    /// `0x0104`: the C compiler (`cl` on a `.c` file).
    CCompiler,
    /// `0x0105`: the C++ compiler (`cl` on a `.cpp` file).
    CppCompiler,
    /// `0x00FF`: the resource converter; one `rc` + `cvtres` resource added
    /// one at `cvtres`'s build.
    ResourceConverter,
    /// Any other product id, and `0x0001` at a build other than 0. A clang-cl
    /// object linked by `link.exe` is counted as `0x0000` at build 0, which
    /// is here.
    Unknown,
}

/// An MSVC toolset, identified by the build its tools write into the Rich
/// header.
///
/// The compiler of toolset `14.<minor>` reports itself as
/// `19.<minor>.<build>` and the linker as `14.<minor>.<build>.0`, both with
/// the same `build`. No Visual Studio product year is given: nothing on the
/// host proves which product shipped a toolset.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub struct MsvcBuild {
    /// The toolset's minor version: `44` for 14.44 (compiler 19.44).
    pub toolset_minor: u8,
    /// The build number the tools write, and print in their banners.
    pub build: u16,
    /// Whether the toolset is a preview release (its banners say so).
    pub preview: bool,
}

impl std::fmt::Display for MsvcBuild {
    /// `MSVC 14.44 (19.44.35230)`, with ` preview` after a preview toolset.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "MSVC 14.{minor} (19.{minor}.{build})",
            minor = self.toolset_minor,
            build = self.build
        )?;
        if self.preview {
            f.write_str(" preview")?;
        }
        Ok(())
    }
}

/// The builds this host's toolsets were seen to write, one row per toolset,
/// each held by `tests/rich_toolchain_host_oracle.rs`, which builds every
/// tool kind with every installed toolset at both widths and compares the
/// entries with the tools' own banners. A build that is not here is `None`.
/// No row is inferred from another, and no range is drawn between them.
const MSVC_BUILDS: &[MsvcBuild] = &[
    // `cl` 19.44.35230, `link` 14.44.35230.0; toolset folder
    // `VC\Tools\MSVC\14.44.35207` (the folder's number is not the tools').
    MsvcBuild {
        toolset_minor: 44,
        build: 35230,
        preview: false,
    },
    // `cl` 19.51.36263, `link` 14.51.36263.0; toolset folder
    // `VC\Tools\MSVC\14.51.36231`.
    MsvcBuild {
        toolset_minor: 51,
        build: 36263,
        preview: false,
    },
    // `cl` 19.52.37029, `link` 14.52.37029.0; toolset folder
    // `VC\Tools\MSVC\14.52.37025`.
    MsvcBuild {
        toolset_minor: 52,
        build: 37029,
        preview: false,
    },
    // `cl` 19.53.36930, `link` 14.53.36930.0 (PREVIEW); toolset folder
    // `VC\Tools\MSVC\14.53.36930`. Below 14.52's build: not monotonic.
    MsvcBuild {
        toolset_minor: 53,
        build: 36930,
        preview: true,
    },
];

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

impl RichHeader {
    /// The one [`RichToolKind::Linker`] entry: the tool that built the image.
    /// `None` when there is none, and when there are several, because which
    /// of them linked the image cannot be told from the header.
    ///
    /// The linker is the entry to name as "built with". The other entries are
    /// mostly not the user's tools (the doc of
    /// [`RichEntry::msvc_version`] says whose they are), and the user's
    /// compiler is never picked out of them by guessing.
    pub fn linker(&self) -> Option<&RichEntry> {
        let mut linkers = self
            .entries
            .iter()
            .filter(|entry| entry.kind() == RichToolKind::Linker);
        let first = linkers.next()?;
        linkers.next().is_none().then_some(first)
    }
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

    fn entry(tool_id: u16, build: u16, count: u32) -> RichEntry {
        RichEntry {
            tool_id,
            build,
            count,
        }
    }

    fn header(entries: Vec<RichEntry>) -> RichHeader {
        RichHeader {
            entries,
            xor_key: 0,
            expected_key: 0,
            checksum_ok: true,
            offset: 0x80,
            length: 0,
        }
    }

    #[test]
    fn each_proven_product_id_is_named_and_every_other_is_unknown() {
        let named = [
            (0x0001, 0, RichToolKind::ImportedFunctions),
            (0x0101, 37029, RichToolKind::ImportLibrary),
            (0x0102, 37029, RichToolKind::Linker),
            (0x0103, 37029, RichToolKind::Masm),
            (0x0104, 37029, RichToolKind::CCompiler),
            (0x0105, 37029, RichToolKind::CppCompiler),
            (0x00FF, 37029, RichToolKind::ResourceConverter),
        ];
        for (tool_id, build, kind) in named {
            assert_eq!(entry(tool_id, build, 1).kind(), kind, "{tool_id:#06x}");
        }
        // The count entry is proven at build 0 only.
        assert_eq!(entry(0x0001, 37029, 1).kind(), RichToolKind::Unknown);
        // A clang-cl object linked by link.exe, and ids nothing proved.
        for tool_id in [0x0000, 0x0002, 0x005D, 0x0093, 0x00FE, 0x0100, 0x0106] {
            assert_eq!(
                entry(tool_id, 37029, 1).kind(),
                RichToolKind::Unknown,
                "{tool_id:#06x}"
            );
        }
    }

    #[test]
    fn a_table_build_is_its_toolset_and_any_other_build_is_none() {
        let version = |build| entry(0x0102, build, 1).msvc_version();
        assert_eq!(
            version(35230),
            Some(MsvcBuild {
                toolset_minor: 44,
                build: 35230,
                preview: false
            })
        );
        assert_eq!(version(36263).map(|v| v.toolset_minor), Some(51));
        assert_eq!(version(37029).map(|v| v.toolset_minor), Some(52));
        let preview = version(36930).expect("14.53 preview is in the table");
        assert_eq!((preview.toolset_minor, preview.preview), (53, true));
        // The CRT's own builds, the build every toolset carries, the toolset
        // folders' numbers, and builds between and beyond the table's: none
        // is answered by a range.
        for build in [35207, 35222, 35721, 36815, 36231, 37025, 36000, 37030, 0] {
            assert_eq!(version(build), None, "build {build}");
        }
        // Every named tool kind answers from the table alike.
        for tool_id in [0x0101, 0x0103, 0x0104, 0x0105, 0x00FF] {
            assert_eq!(
                entry(tool_id, 37029, 1)
                    .msvc_version()
                    .map(|v| v.toolset_minor),
                Some(52)
            );
        }
        // A count, and an unproven product id, are not a toolset even at a
        // table build.
        assert_eq!(entry(0x0001, 0, 0x87).msvc_version(), None);
        assert_eq!(entry(0x0001, 37029, 1).msvc_version(), None);
        assert_eq!(entry(0x0000, 37029, 1).msvc_version(), None);
    }

    #[test]
    fn the_table_holds_each_build_once() {
        for (i, row) in MSVC_BUILDS.iter().enumerate() {
            assert!(
                MSVC_BUILDS[i + 1..]
                    .iter()
                    .all(|other| other.build != row.build),
                "build {} has two rows",
                row.build
            );
        }
    }

    #[test]
    fn a_build_displays_as_its_toolset_and_compiler_version() {
        let release = entry(0x0102, 35230, 1).msvc_version().expect("in table");
        assert_eq!(release.to_string(), "MSVC 14.44 (19.44.35230)");
        let preview = entry(0x0102, 36930, 1).msvc_version().expect("in table");
        assert_eq!(preview.to_string(), "MSVC 14.53 (19.53.36930) preview");
    }

    #[test]
    fn the_linker_is_the_one_linker_entry_and_none_when_ambiguous() {
        let one = header(vec![
            entry(0x0105, 35222, 143),
            entry(0x0001, 0, 0x87),
            entry(0x0104, 37029, 1),
            entry(0x0102, 37029, 1),
        ]);
        assert_eq!(one.linker(), Some(&entry(0x0102, 37029, 1)));
        assert_eq!(header(vec![entry(0x0104, 37029, 1)]).linker(), None);
        assert_eq!(header(Vec::new()).linker(), None);
        let two = header(vec![entry(0x0102, 37029, 1), entry(0x0102, 36263, 1)]);
        assert_eq!(two.linker(), None);
        let three = header(vec![
            entry(0x0102, 37029, 1),
            entry(0x0104, 37029, 1),
            entry(0x0102, 37029, 2),
            entry(0x0102, 35230, 1),
        ]);
        assert_eq!(three.linker(), None);
        // A linker whose build the table does not know is still the linker;
        // only its version is unknown.
        let unknown = header(vec![entry(0x0102, 40000, 1)]);
        assert_eq!(unknown.linker().map(RichEntry::msvc_version), Some(None));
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
