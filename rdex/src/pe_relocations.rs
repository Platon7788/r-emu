//! The base-relocation walk **by the Windows loader's rule** — hardening
//! wave 5, task 8.
//!
//! `ntdll`'s `LdrRelocateImageWithBias` walks the directory block by block:
//! `count = (SizeOfBlock - 8) / 2` entries follow each 8-byte header, and
//! nothing requires `SizeOfBlock` to be a multiple of four — `object`'s
//! `relocation.rs:41` does (`size & 3 != 0` is a refusal there), and
//! `Engine.dll`'s two blocks are `0xa` and `0x12` bytes: no `ABSOLUTE`
//! padding, which the loader never asked for. Each block is then handed to
//! `LdrProcessRelocationBlockLongLong`, whose arithmetic per type is
//! reproduced in [`apply_relocations`] exactly, `HIGHADJ`'s consumed second
//! entry and `+0x8000` rounding included, and **measured against the
//! host's bytes** on relocated fixtures in `rdex/tests/loader_parity_oracle.rs`
//! rather than remembered.
//!
//! What is refused, by name: a block whose `SizeOfBlock` is below the 8-byte
//! header (zero included — the host refuses it, measured, so `PE1002` is
//! reserved and never emitted), a block that runs past the directory's
//! declared size, fewer than eight bytes of the declared size left after the
//! last block (ntdll reads a header there anyway; measured), more than
//! [`MAX_RELOCATION_BLOCKS`] blocks — the walk's refusals, typed as
//! [`RelocationRefusal`], plus its own check that the source holds the
//! directory at all — and, when the blocks are applied, a relocation type
//! the loader does not apply (`ntdll` returns `NULL` from the block, which
//! becomes
//! `STATUS_INVALID_IMAGE_FORMAT`), an entry whose target leaves the image
//! (the loader would fault writing it), and a `HIGHADJ` with no entry after
//! it. What is accepted and **named** ([`LoadNote`]): an unaligned block
//! (`PE1001`) and `HIGHADJ` pairs (`PE1009`). The relocation table is not read at all when
//! the image sits at its preferred base — `PeImage` notes that as `PE1003`
//! — because the loader does not read it either.

use anyhow::Result;

use crate::pe_image::PeImage;
use crate::pe_load_note::LoadNote;
use crate::sparse_image::SparseImage;

/// The kinds of base relocation this loader applies: exactly the set
/// `ntdll`'s `LdrProcessRelocationBlockLongLong` applies, and no `Other`.
/// A type outside this set is refused by name at load — see
/// [`crate::pe_relocations::apply_relocations`] for why a skip would be a
/// bug rather than a feature.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RelocationKind {
    /// `IMAGE_REL_BASED_ABSOLUTE`. A no-op by definition — the padding that
    /// rounds a relocation block out to four bytes, when a linker bothers.
    Absolute,
    /// `IMAGE_REL_BASED_HIGH`: the high 16 bits of a 32-bit address.
    High,
    /// `IMAGE_REL_BASED_LOW`: the low 16 bits of a 32-bit address.
    Low,
    /// `IMAGE_REL_BASED_HIGHLOW`: a 32-bit address in the image.
    HighLow,
    /// `IMAGE_REL_BASED_HIGHADJ`: the high 16 bits, adjusted by the low
    /// half carried in the *next* table entry, which the walk consumes.
    HighAdj,
    /// `IMAGE_REL_BASED_DIR64`: a 64-bit address in the image.
    Dir64,
}

impl RelocationKind {
    /// How many bytes of the image a site of this kind covers.
    pub fn width(self) -> usize {
        match self {
            RelocationKind::Absolute => 0,
            RelocationKind::High | RelocationKind::Low | RelocationKind::HighAdj => 2,
            RelocationKind::HighLow => 4,
            RelocationKind::Dir64 => 8,
        }
    }

    /// The kind for an `IMAGE_REL_BASED_*` number, or `None` for a type the
    /// loader does not apply. The one table of what is applied and how wide:
    /// [`crate::pe_relocations::apply_relocations`] refuses by this `None`
    /// and slices by [`width`](Self::width).
    pub fn from_type(typ: u16) -> Option<RelocationKind> {
        Some(match typ {
            crate::pe_relocations::IMAGE_REL_BASED_ABSOLUTE => RelocationKind::Absolute,
            crate::pe_relocations::IMAGE_REL_BASED_HIGH => RelocationKind::High,
            crate::pe_relocations::IMAGE_REL_BASED_LOW => RelocationKind::Low,
            crate::pe_relocations::IMAGE_REL_BASED_HIGHLOW => RelocationKind::HighLow,
            crate::pe_relocations::IMAGE_REL_BASED_HIGHADJ => RelocationKind::HighAdj,
            crate::pe_relocations::IMAGE_REL_BASED_DIR64 => RelocationKind::Dir64,
            _ => return None,
        })
    }
}

/// How many bytes of a block's entries the walk reads at a time: a page,
/// 2,048 entries.
const ENTRY_PAGE: usize = 4096;

/// Where applying the blocks stopped and why — what
/// `PeLoadError::MalformedRelocations` is built from when the blocks walked
/// but one of them cannot be applied (wave 6 task 1). Crate-private: the
/// public doors are the `anyhow` functions below and the typed load. The
/// walk's own refusal is the public [`RelocationWalkError`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RelocationApplyError {
    /// The block being applied when it stopped, from zero.
    pub block_index: u32,
    /// The sentence.
    pub reason: String,
}

impl RelocationApplyError {
    fn new(block_index: usize, reason: String) -> Self {
        RelocationApplyError {
            block_index: u32::try_from(block_index).unwrap_or(u32::MAX),
            reason,
        }
    }
}

/// Why the walk refused the chain, typed (task FACADE3 fix round 1). Each
/// variant is one of the walk's refusals described in the module doc;
/// [`DirectoryOutsideImage`](Self::DirectoryOutsideImage) is the walk's own
/// check that the source holds the directory, not a loader refusal.
///
/// `#[non_exhaustive]`, and so is every variant: only the walk builds one,
/// and a refusal or a field added later is not a break.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum RelocationRefusal {
    /// `rva..rva + size` of the directory does not lie inside the bytes the
    /// source holds — the walk's own check, before any block is read (the
    /// loader maps the whole image and never meets it).
    #[non_exhaustive]
    DirectoryOutsideImage {
        /// The directory's RVA.
        rva: u32,
        /// Its declared size.
        size: u32,
        /// How many bytes the source holds.
        image_size: u32,
    },
    /// Fewer than eight bytes of the declared size are left after the last
    /// block: ntdll reads a header there anyway, and the loader refuses.
    #[non_exhaustive]
    TrailingBytes {
        /// The bytes left.
        remaining: u32,
    },
    /// A block's `SizeOfBlock` is below its own 8-byte header (zero
    /// included: it is not a terminator).
    #[non_exhaustive]
    BlockBelowHeader {
        /// The block's `VirtualAddress`.
        page_rva: u32,
        /// Its `SizeOfBlock`.
        size_of_block: u32,
    },
    /// A block's `SizeOfBlock` is larger than what is left of the
    /// directory's declared size.
    #[non_exhaustive]
    BlockPastDirectory {
        /// The block's `VirtualAddress`.
        page_rva: u32,
        /// Its `SizeOfBlock`.
        size_of_block: u32,
        /// The bytes of the declared size left at its header.
        remaining: u32,
    },
    /// More than [`MAX_RELOCATION_BLOCKS`] blocks.
    #[non_exhaustive]
    TooManyBlocks {
        /// The ceiling.
        max: u32,
    },
    /// More decoded entries than the file's bytes can hold. One entry is
    /// two bytes, so a file holds at most half as many entries as it has
    /// bytes; sections that map one `.reloc` more than once decode those
    /// bytes more than once (task FUZZ-F1). The walk stops before it stores
    /// the entries past the ceiling.
    #[non_exhaustive]
    SitesPastFile {
        /// The most entries the source may list (`file_len / 2`, or half
        /// the bytes a memory held, for an image read back out of one).
        limit: u32,
    },
}

/// The walk's refusal, with **what it walked before it** (task FACADE3 fix
/// round 1, VectRE request R17): the answer of [`relocation_blocks_of_typed`].
///
/// A dump saved as a PE often carries a broken chain; the blocks in front of
/// the break are still the loader's blocks, and a reader that wants the
/// pointer sites they name keeps them from [`blocks`](Self::blocks). The
/// walk itself refuses, as the loader does: [`relocation_blocks_of`] and the
/// image load answer the same chain with an error and no blocks.
///
/// `#[non_exhaustive]`: only the walk builds one.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct RelocationWalkError {
    /// The block the walk stopped at, from zero — `blocks.len()`: every
    /// block before it walked.
    pub block_index: u32,
    /// Where that block's header is, in bytes from the directory's start
    /// (the loader's pointer: for an odd `SizeOfBlock` one byte short of
    /// the declared sizes' sum); `0` for [`RelocationRefusal::DirectoryOutsideImage`].
    pub offset: u32,
    /// Why, typed.
    pub refusal: RelocationRefusal,
    /// Why, as the sentence [`relocation_blocks_of`]'s error carries.
    pub reason: String,
    /// The blocks walked before the refusal, in order, exactly as a walk of
    /// the directory cut before the refused block would answer them.
    pub blocks: Vec<RelocationBlock>,
    /// The notes on those blocks (`PE1001`); none about the refused one.
    pub notes: Vec<LoadNote>,
}

impl std::fmt::Display for RelocationWalkError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.reason)
    }
}

impl std::error::Error for RelocationWalkError {}

/// `sizeof(IMAGE_BASE_RELOCATION)`.
const BLOCK_HEADER_SIZE: u32 = 8;

/// The most relocation blocks the walk will read before calling the table
/// malformed. Lives in the ceilings registry since wave 6 (D7); re-exported
/// here because this is the path callers found it at.
pub use crate::limits::MAX_RELOCATION_BLOCKS;

/// `IMAGE_REL_BASED_ABSOLUTE`.
pub const IMAGE_REL_BASED_ABSOLUTE: u16 = 0;
/// `IMAGE_REL_BASED_HIGH`.
pub const IMAGE_REL_BASED_HIGH: u16 = 1;
/// `IMAGE_REL_BASED_LOW`.
pub const IMAGE_REL_BASED_LOW: u16 = 2;
/// `IMAGE_REL_BASED_HIGHLOW`.
pub const IMAGE_REL_BASED_HIGHLOW: u16 = 3;
/// `IMAGE_REL_BASED_HIGHADJ`.
pub const IMAGE_REL_BASED_HIGHADJ: u16 = 4;
/// `IMAGE_REL_BASED_DIR64`.
pub const IMAGE_REL_BASED_DIR64: u16 = 10;

/// One `IMAGE_BASE_RELOCATION` block, entries decoded as `(type, offset)`.
///
/// A plain struct of public fields, **not** `#[non_exhaustive]`, on purpose
/// (task FACADE3): it is also the input of [`apply_relocations`] and
/// [`apply_relocations_recording`], and callers build it by hand there (this
/// crate's own relocation and never-panic tests do). Its three fields are the
/// block as the format lays it out, header and entries; anything derived
/// from them is a method, not a field.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelocationBlock {
    /// The block's `VirtualAddress`: the page its offsets are relative to.
    pub page_rva: u32,
    /// The block's `SizeOfBlock`, exactly as the file declares it.
    pub size_of_block: u32,
    /// `(type, offset)` per entry, `(SizeOfBlock - 8) / 2` of them, in
    /// order — a `HIGHADJ`'s addend entry is here as its raw
    /// `(type, offset)` too, since it is [`apply_relocations`] that knows
    /// to consume it. Walked over a `PeImage`, the entries that lie in the
    /// image's zero fill — `(ABSOLUTE, 0)`, no-ops — are counted in a
    /// `PE1015` note rather than listed (task FUZZ-F1 round 1), so a block
    /// reaching into zero fill has that many fewer.
    ///
    /// **`entries[i]` is then not the entry at block offset `8 + 2i`.** The
    /// entries left out need not be a tail: a block that runs from
    /// `.reloc`'s raw data through zero fill into the next section's raw
    /// data lists held entries after the ones left out. The `PE1015` note
    /// says where they were — the block offsets of the first and the last
    /// left out — and every entry left out is a no-op, so applying the
    /// listed entries in order is applying the block.
    pub entries: Vec<(u16, u16)>,
}

/// Where one relocated site was written, for the rebase check.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AppliedSite {
    /// The RVA written.
    pub rva: u32,
    /// The relocation kind applied there — which says how many bytes.
    pub kind: RelocationKind,
}

/// The bytes of an image, RVA-indexed, that the walk reads the directory
/// from. `PeImage` is one; a test's buffer is another.
///
/// **The directory's bytes alone are enough** (task FACADE3, VectRE request
/// R17): the walk reads nothing outside `rva..rva + size` of
/// [`relocation_directory`](Self::relocation_directory) — the entries'
/// targets are only decoded, never read — so a dump module whose directory
/// was copied out of captured pages is a source with those bytes as
/// [`image_bytes`](Self::image_bytes) and `Some((0, len))` as its directory.
///
/// An open trait, on purpose: implementing it is how a caller hands the walk
/// its bytes. A method added to it later comes with a default body, or it
/// is a declared break.
pub trait RelocationSource {
    /// The image, RVA == offset.
    fn image_bytes(&self) -> &[u8];
    /// `IMAGE_DIRECTORY_ENTRY_BASERELOC` as `(rva, size)`, or `None`.
    fn relocation_directory(&self) -> Option<(u32, u32)>;
}

/// Where the walk reads the directory from: a [`RelocationSource`]'s flat
/// bytes, or a [`PeImage`]'s sparse image (task FUZZ-F1, which took
/// `RelocationSource` off `PeImage`: its bytes are no longer one slice).
pub(crate) trait DirectoryBytes {
    /// `IMAGE_DIRECTORY_ENTRY_BASERELOC` as `(rva, size)`, or `None`.
    fn directory(&self) -> Option<(u32, u32)>;
    /// The image's size in bytes.
    fn image_len(&self) -> usize;
    /// The `into.len()` bytes at `rva`, which the walk has checked lie
    /// inside the directory, and the directory inside the image.
    fn read_into(&self, rva: usize, into: &mut [u8]);
    /// Whether the byte at `rva` is one the image holds, and where that run
    /// — or the zero fill `rva` lies in — ends; `None` when the source
    /// cannot say (a flat source: every byte is held).
    fn stretch(&self, rva: usize) -> Option<(bool, usize)> {
        let _ = rva;
        None
    }
    /// The most relocation entries the walk lists. One entry is two bytes
    /// of the file, so the default is half the image. A [`PeImage`] says
    /// half the file it was loaded from.
    fn site_limit(&self) -> usize {
        self.image_len() / 2
    }
    /// A lenient load stops at [`site_limit`](Self::site_limit) and keeps
    /// what it listed. Anything else refuses ([`RelocationRefusal::SitesPastFile`]).
    fn cut_sites(&self) -> bool {
        false
    }
}

impl DirectoryBytes for &dyn RelocationSource {
    fn directory(&self) -> Option<(u32, u32)> {
        self.relocation_directory()
    }
    fn image_len(&self) -> usize {
        self.image_bytes().len()
    }
    fn read_into(&self, rva: usize, into: &mut [u8]) {
        into.copy_from_slice(&self.image_bytes()[rva..rva + into.len()]);
    }
}

/// The relocation blocks of `image`, walked as `LdrRelocateImageWithBias`
/// walks them, with the leniencies named. An image with no relocation
/// directory has no blocks.
pub fn relocation_blocks(image: &PeImage) -> Result<(Vec<RelocationBlock>, Vec<LoadNote>)> {
    relocation_blocks_walk(image).map_err(|error| anyhow::anyhow!("{}", error.reason))
}

/// [`relocation_blocks`] with its refusal typed: what
/// [`relocation_blocks_of_typed`] answers for a [`RelocationSource`],
/// answered for a [`PeImage`] — which is not one since task FUZZ-F1, its
/// bytes being a sparse image rather than one slice. The walk reads the
/// directory through the image, a page of entries at a time.
///
/// Over a lenient image ([`DirectoryPolicy::Lenient`](crate::pe_image::DirectoryPolicy::Lenient),
/// which every `from_mapped_memory*` image is) a directory listing more
/// entries than the image's ceiling is not refused: the walk keeps the
/// entries up to it, and its notes end with
/// [`LoadNote::RelocationSitesCapped`] (`PE0134`), carrying the ceiling, the
/// entries kept and the entries of the cut block left undecoded (task
/// R26.1). [`relocation_blocks`] returns the same notes.
pub fn relocation_blocks_typed(
    image: &PeImage,
) -> std::result::Result<(Vec<RelocationBlock>, Vec<LoadNote>), RelocationWalkError> {
    relocation_blocks_walk(image)
}

/// [`relocation_blocks`] over any [`RelocationSource`].
pub fn relocation_blocks_of(
    source: &dyn RelocationSource,
) -> Result<(Vec<RelocationBlock>, Vec<LoadNote>)> {
    relocation_blocks_walk(&source).map_err(|error| anyhow::anyhow!("{}", error.reason))
}

/// [`relocation_blocks_of`] with its refusal typed: which block, where, why
/// ([`RelocationRefusal`]), and the blocks and notes walked before it (task
/// FACADE3 fix round 1, VectRE request R17). The `Ok` answer is
/// [`relocation_blocks_of`]'s; so is the refusal's sentence.
pub fn relocation_blocks_of_typed(
    source: &dyn RelocationSource,
) -> std::result::Result<(Vec<RelocationBlock>, Vec<LoadNote>), RelocationWalkError> {
    relocation_blocks_walk(&source)
}

#[cfg(test)]
thread_local! {
    /// Under the tests, the relocation walks this thread has made (task
    /// X86-RECALL C1d): a test reads it to see that a read refused before
    /// it is made is never made.
    pub(crate) static WALKS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// [`relocation_blocks_of_typed`]: the one walk. A lenient source
/// ([`DirectoryBytes::cut_sites`]) stops at its entry ceiling and keeps the
/// blocks it listed; its last note is then the
/// [`LoadNote::RelocationSitesCapped`] that says so (task R26.1: before it
/// the public walks answered a cut as if the directory had ended).
pub(crate) fn relocation_blocks_walk<D: DirectoryBytes + ?Sized>(
    source: &D,
) -> std::result::Result<(Vec<RelocationBlock>, Vec<LoadNote>), RelocationWalkError> {
    #[cfg(test)]
    WALKS.with(|walks| walks.set(walks.get() + 1));
    let Some((directory_rva, directory_size)) = source.directory() else {
        return Ok((Vec::new(), Vec::new()));
    };
    let image_size = u32::try_from(source.image_len()).unwrap_or(u32::MAX);
    if directory_rva
        .checked_add(directory_size)
        .is_none_or(|end| end > image_size)
    {
        return Err(RelocationWalkError {
            block_index: 0,
            offset: 0,
            refusal: RelocationRefusal::DirectoryOutsideImage {
                rva: directory_rva,
                size: directory_size,
                image_size,
            },
            reason: format!(
                "the base relocation directory at RVA {directory_rva:#x} with size {directory_size:#x} does not lie inside the image's {image_size:#x} bytes"
            ),
            blocks: Vec::new(),
            notes: Vec::new(),
        });
    };

    let mut blocks = Vec::new();
    let mut notes = Vec::new();
    let refuse = |blocks: Vec<RelocationBlock>,
                  notes: Vec<LoadNote>,
                  offset: u32,
                  refusal: RelocationRefusal,
                  reason: String| RelocationWalkError {
        block_index: u32::try_from(blocks.len()).unwrap_or(u32::MAX),
        offset,
        refusal,
        reason,
        blocks,
        notes,
    };
    // ntdll's walk, mirrored (fix round 1, B2): `LdrRelocateImageWithBias`
    // keeps `TotalCountBytes`, subtracts each block's `SizeOfBlock` from it,
    // and takes the next block from where `LdrProcessRelocationBlockLongLong`
    // stopped — `8 + 2 * count` bytes on, which for an odd `SizeOfBlock` is
    // one byte short of the declared size. `offset` is the loader's
    // pointer, `remaining` its count; they agree only when every
    // `SizeOfBlock` is even. Measured on `size_of_block_9` and
    // `trailing_four_bytes` (`loader_parity_oracle.rs`).
    let mut offset = 0u32;
    let mut remaining = directory_size;
    // Entries listed so far, against [`DirectoryBytes::site_limit`].
    let mut decoded = 0usize;
    while remaining != 0 {
        if remaining < BLOCK_HEADER_SIZE {
            return Err(refuse(
                blocks,
                notes,
                offset,
                RelocationRefusal::TrailingBytes { remaining },
                format!(
                    "the base relocation directory has {remaining} byte(s) left after its last block, at offset {offset:#x} of its declared size {directory_size:#x}: ntdll reads a block header there and walks whatever it says; the loader refuses the image (measured)"
                ),
            ));
        }
        let at = (directory_rva + offset) as usize;
        let mut header = [0u8; 8];
        source.read_into(at, &mut header);
        let page_rva = u32::from_le_bytes(header[..4].try_into().expect("4 bytes"));
        let size_of_block = u32::from_le_bytes(header[4..].try_into().expect("4 bytes"));
        // A zero `SizeOfBlock` is not a terminator. The brief expected it to
        // be one (`PE1002`); the host refused both fixtures that carry one
        // (2026-09-18, `loader_parity_oracle.rs`) — `ntdll` subtracts the
        // header from the size and walks the underflow — so it is refused
        // here too, by name, with the rest of the too-small sizes.
        if size_of_block < BLOCK_HEADER_SIZE {
            return Err(refuse(
                blocks,
                notes,
                offset,
                RelocationRefusal::BlockBelowHeader {
                    page_rva,
                    size_of_block,
                },
                format!(
                    "the base relocation block at offset {offset:#x} of the directory (page {page_rva:#x}) declares SizeOfBlock {size_of_block:#x}, smaller than its own 8-byte header; ntdll computes (SizeOfBlock - 8) / 2 entries from it and walks the underflow, and the loader refuses the image (measured: ERROR_BAD_EXE_FORMAT from the x64 loader, ERROR_NOACCESS from the x86 one)"
                ),
            ));
        }
        if size_of_block > remaining {
            return Err(refuse(
                blocks,
                notes,
                offset,
                RelocationRefusal::BlockPastDirectory {
                    page_rva,
                    size_of_block,
                    remaining,
                },
                format!(
                    "the base relocation block at offset {offset:#x} of the directory (page {page_rva:#x}) declares SizeOfBlock {size_of_block:#x} with only {remaining:#x} byte(s) of the directory's declared size {directory_size:#x} left; ntdll's running count would underflow"
                ),
            ));
        }
        // The ceiling before the block's note (fix round 1 of task FACADE3),
        // so a refusal's notes are about the blocks it hands back; the `Ok`
        // answer's notes are unchanged.
        if blocks.len() as u32 >= MAX_RELOCATION_BLOCKS {
            return Err(refuse(
                blocks,
                notes,
                offset,
                RelocationRefusal::TooManyBlocks {
                    max: MAX_RELOCATION_BLOCKS,
                },
                format!(
                    "the base relocation directory holds more than {MAX_RELOCATION_BLOCKS} blocks (pe_relocations::MAX_RELOCATION_BLOCKS); a block covers a page, so that is a table for an image larger than the address space"
                ),
            ));
        }
        if !size_of_block.is_multiple_of(4) {
            notes.push(LoadNote::UnalignedRelocationBlock {
                page_rva,
                size_of_block,
            });
        }
        let count = (size_of_block - BLOCK_HEADER_SIZE) / 2;
        let entries_at = at + BLOCK_HEADER_SIZE as usize;
        // Listed entries, not declared ones: a block that runs into zero
        // fill counts those and stores nothing (round 1). The ceiling is
        // half the file, one entry per two bytes, so a `.reloc` mapped by
        // several sections cannot list the same bytes once per section
        // (task FUZZ-F1).
        let room = source.site_limit().saturating_sub(decoded);
        let (entries, skipped, unread) = block_entries(source, entries_at, count as usize, room);
        if let Some(skipped) = skipped {
            notes.push(LoadNote::RelocationEntriesInZeroFill {
                page_rva,
                count: u32::try_from(skipped.count).unwrap_or(u32::MAX),
                first_offset: entry_offset(skipped.first),
                last_offset: entry_offset(skipped.last),
            });
        }
        if unread > 0 {
            let limit = u32::try_from(source.site_limit()).unwrap_or(u32::MAX);
            if !source.cut_sites() {
                return Err(refuse(
                    blocks,
                    notes,
                    offset,
                    RelocationRefusal::SitesPastFile { limit },
                    format!(
                        "the base relocation directory decodes more entries than the file's {:#x} bytes can hold ({limit} entries, two bytes each); sections that map one .reloc more than once would list it once per section, and the walk stops before it stores them",
                        u64::from(limit).saturating_mul(2)
                    ),
                ));
            }
            let kept = u32::try_from(decoded + entries.len()).unwrap_or(u32::MAX);
            if !entries.is_empty() {
                blocks.push(RelocationBlock {
                    page_rva,
                    size_of_block,
                    entries,
                });
            }
            // The cut is the walk's last note (task R26.1): the answer is
            // the blocks listed, and the note says where the walk stopped.
            notes.push(LoadNote::RelocationSitesCapped {
                limit,
                kept,
                omitted: unread as u64,
            });
            return Ok((blocks, notes));
        }
        decoded += entries.len();
        blocks.push(RelocationBlock {
            page_rva,
            size_of_block,
            entries,
        });
        // The loader's pointer moves by what it read, its count by what
        // the block declared.
        offset += BLOCK_HEADER_SIZE + 2 * count;
        remaining -= size_of_block;
    }
    Ok((blocks, notes))
}

/// The `count` entries of a block at `entries_at`, and how many of them were
/// left out as the image's zero fill (task FUZZ-F1 round 1).
///
/// An entry wholly in zero fill is `(ABSOLUTE, 0)` — the no-op the loader
/// walks past — so the entries read are those the image holds, a page at a
/// time, and a stretch of zero fill is counted in one step, not listed: a
/// block whose `SizeOfBlock` reached 64 MiB into zero fill held 134 MB of
/// no-ops before round 1. The one zero entry that is not a no-op is the one
/// after a `HIGHADJ`, its addend: that one is listed. A flat source holds
/// every byte, and its every entry is listed.
/// `max_listed` is how many more entries the walk may store. The third
/// value is how many of `count` were not consumed because that ceiling was
/// reached — zero when the block was read to its end. A `HIGHADJ` is not
/// listed unless its addend is listed with it, so the cut is never in the
/// middle of a pair.
fn block_entries<D: DirectoryBytes + ?Sized>(
    source: &D,
    entries_at: usize,
    count: usize,
    max_listed: usize,
) -> (Vec<(u16, u16)>, Option<Skipped>, usize) {
    let mut entries: Vec<(u16, u16)> = Vec::new();
    let mut skipped_entries: Option<Skipped> = None;
    // Whether the last entry listed is a HIGHADJ whose addend is next.
    let mut addend_next = false;
    fn push(entries: &mut Vec<(u16, u16)>, addend_next: &mut bool, entry: (u16, u16)) {
        if *addend_next {
            *addend_next = false;
        } else if entry.0 == IMAGE_REL_BASED_HIGHADJ {
            *addend_next = true;
        }
        entries.push(entry);
    }
    /// No room for `entry` under `max_listed`, leaving a `HIGHADJ` room for
    /// its addend when the block has one (`addend_exists`): a `HIGHADJ` that
    /// ends its block has none, and is listed like any other entry, for
    /// the apply to refuse by name (R26 fix round 1, I1).
    fn full(
        entries: &[(u16, u16)],
        addend_next: bool,
        entry: (u16, u16),
        addend_exists: bool,
        max_listed: usize,
    ) -> bool {
        if addend_next {
            return false;
        }
        if entries.len() >= max_listed {
            return true;
        }
        entry.0 == IMAGE_REL_BASED_HIGHADJ && addend_exists && entries.len() + 1 >= max_listed
    }
    let mut page = [0u8; ENTRY_PAGE];
    let mut index = 0usize;
    while index < count {
        let at = entries_at + 2 * index;
        let stretch = source.stretch(at);
        let mut limit = usize::MAX;
        match stretch {
            Some((false, zero_end)) => {
                let whole = ((zero_end - at) / 2).min(count - index);
                if whole > 0 {
                    // Zero fill is counted, not listed, so it does not spend
                    // the ceiling. The one listed byte is a HIGHADJ's addend.
                    let mut first = index;
                    if addend_next {
                        if entries.len() >= max_listed {
                            break;
                        }
                        push(&mut entries, &mut addend_next, (0, 0));
                        first += 1;
                    }
                    let last = index + whole - 1;
                    if first <= last {
                        let skipped = skipped_entries.get_or_insert(Skipped {
                            count: 0,
                            first,
                            last,
                        });
                        skipped.count += last - first + 1;
                        skipped.last = last;
                    }
                    index += whole;
                    continue;
                }
                // An entry across the edge of the zero fill: read it.
                limit = 1;
            }
            Some((true, held_end)) => limit = (held_end - at).div_ceil(2),
            None => {}
        }
        if entries.len() >= max_listed && !addend_next {
            break;
        }
        let n = (ENTRY_PAGE / 2).min(count - index).min(limit);
        source.read_into(at, &mut page[..2 * n]);
        let mut took = 0usize;
        for pair in page[..2 * n].as_chunks::<2>().0 {
            let raw = u16::from_le_bytes(*pair);
            let entry = (raw >> 12, raw & 0xfff);
            if full(
                &entries,
                addend_next,
                entry,
                index + took + 1 < count,
                max_listed,
            ) {
                break;
            }
            push(&mut entries, &mut addend_next, entry);
            took += 1;
        }
        index += took;
        if took < n {
            break;
        }
    }
    (entries, skipped_entries, count - index)
}

/// The entries of one block [`block_entries`] left out as zero fill: how
/// many, and the indices of the first and the last.
struct Skipped {
    count: usize,
    first: usize,
    last: usize,
}

/// The block offset of entry `index`: `8 + 2 × index`, saturated.
fn entry_offset(index: usize) -> u32 {
    u32::try_from(index)
        .ok()
        .and_then(|index| index.checked_mul(2))
        .and_then(|offset| offset.checked_add(BLOCK_HEADER_SIZE))
        .unwrap_or(u32::MAX)
}

/// Apply `blocks` to `image` for a rebase of `delta`, exactly as
/// `LdrProcessRelocationBlockLongLong` does, and say which sites were
/// written. `is_64_bit` decides nothing about the arithmetic — `ntdll` uses
/// one routine for both widths, and a site above 4 GiB is refused by both
/// loaders (measured, `page_rva_wraps`) — and is kept so a caller can say
/// which image it is applying to; every type is applied at either width, as
/// the loader applies it.
///
/// Returns the `HIGHADJ` notes (`PE1009`). Refuses by name a type the
/// loader does not apply, a target that leaves the image, and a `HIGHADJ`
/// at the end of its block.
pub fn apply_relocations(
    image: &mut [u8],
    blocks: &[RelocationBlock],
    delta: u64,
    is_64_bit: bool,
) -> Result<Vec<LoadNote>> {
    let (sites, notes) = apply_relocations_recording(image, blocks, delta, is_64_bit)?;
    drop(sites);
    Ok(notes)
}

/// [`apply_relocations`], also returning every site written — what
/// `PeImage::relocations` is built from.
pub fn apply_relocations_recording(
    image: &mut [u8],
    blocks: &[RelocationBlock],
    delta: u64,
    _is_64_bit: bool,
) -> Result<(Vec<AppliedSite>, Vec<LoadNote>)> {
    apply_relocations_walk(image, blocks, delta)
        .map_err(|error| anyhow::anyhow!("{}", error.reason))
}

/// What the apply writes into (task FUZZ-F1): a flat buffer — the public
/// [`apply_relocations`] — or a [`PeImage`]'s sparse image. The walk checks
/// every site against [`target_len`](Self::target_len) before it loads or
/// stores there.
pub(crate) trait RelocationTarget {
    /// The image's size in bytes.
    fn target_len(&self) -> u64;
    /// The `N` bytes at `at`, inside the image.
    fn load<const N: usize>(&self, at: usize) -> [u8; N];
    /// Write `bytes` at `at`, inside the image.
    fn store(&mut self, at: usize, bytes: &[u8]);
}

impl RelocationTarget for [u8] {
    fn target_len(&self) -> u64 {
        self.len() as u64
    }
    fn load<const N: usize>(&self, at: usize) -> [u8; N] {
        self[at..at + N].try_into().expect("inside the image")
    }
    fn store(&mut self, at: usize, bytes: &[u8]) {
        self[at..at + bytes.len()].copy_from_slice(bytes);
    }
}

impl RelocationTarget for crate::sparse_image::Writer<'_> {
    fn target_len(&self) -> u64 {
        self.len() as u64
    }
    fn load<const N: usize>(&self, at: usize) -> [u8; N] {
        let mut bytes = [0u8; N];
        self.read(at, &mut bytes);
        bytes
    }
    fn store(&mut self, at: usize, bytes: &[u8]) {
        self.write(at, bytes);
    }
}

impl RelocationTarget for SparseImage {
    fn target_len(&self) -> u64 {
        self.len() as u64
    }
    fn load<const N: usize>(&self, at: usize) -> [u8; N] {
        self.read_array(at).expect("inside the image")
    }
    fn store(&mut self, at: usize, bytes: &[u8]) {
        let written = self.write(at, bytes);
        debug_assert!(written, "inside the image");
    }
}

/// [`apply_relocations_recording`], the error saying which block the walk
/// stopped at.
pub(crate) fn apply_relocations_walk<T: RelocationTarget + ?Sized>(
    image: &mut T,
    blocks: &[RelocationBlock],
    delta: u64,
) -> std::result::Result<(Vec<AppliedSite>, Vec<LoadNote>), RelocationApplyError> {
    let image_size = image.target_len();
    // One record a site, the entries already decoded and capped at half the
    // file: sized once rather than grown by doubling (fix round 3, IMP-1).
    let mut sites = Vec::with_capacity(blocks.iter().map(|block| block.entries.len()).sum());
    let mut notes = Vec::new();
    // `(ULONG)Diff` in ntdll: the 16- and 32-bit forms use the low half.
    let diff32 = delta as u32;
    for (block_index, block) in blocks.iter().enumerate() {
        let mut high_adj = 0u32;
        let mut entries = block.entries.iter();
        while let Some(&(typ, offset)) = entries.next() {
            // `VirtualAddress + Offset` above 4 GiB: a page RVA of
            // `0xfffff001` with offset `0xfff`. The first cut wrapped it to
            // RVA 0 (the DOS header) and would have relocated the header;
            // the host refuses the image at both widths (measured
            // 2026-09-19, `page_rva_wraps`: ERROR_NOACCESS from each
            // loader — the 64-bit pointer lands 4 GiB above the image, and
            // the 32-bit loader does not wrap onto the header either). So
            // it is refused here by name (fix round 1, L5).
            let Some(rva) = block.page_rva.checked_add(u32::from(offset)) else {
                return Err(RelocationApplyError::new(
                    block_index,
                    format!(
                        "a {} relocation in the block for page {:#x} at offset {offset:#x} targets an RVA above 4 GiB, outside this image's {image_size:#x} bytes; the loader faults writing it and refuses the image (measured at both widths)",
                        relocation_type_name(typ),
                        block.page_rva
                    ),
                ));
            };
            let width: u64 = match RelocationKind::from_type(typ) {
                Some(kind) => kind.width() as u64,
                None => {
                    return Err(RelocationApplyError::new(
                        block_index,
                        format!(
                            "unsupported base relocation type {typ} ({}) at RVA {rva:#x}, in the relocation block for page {:#x}. ntdll's LdrProcessRelocationBlockLongLong applies ABSOLUTE, HIGH, LOW, HIGHLOW, HIGHADJ and DIR64 and returns NULL for anything else, which the loader turns into STATUS_INVALID_IMAGE_FORMAT; this loader refuses the same set",
                            relocation_type_name(typ),
                            block.page_rva
                        ),
                    ));
                }
            };
            if width > 0 && u64::from(rva) + width > image_size {
                return Err(RelocationApplyError::new(
                    block_index,
                    format!(
                        "a {} relocation in the block for page {:#x} targets RVA {rva:#x}, which is outside this image's {image_size:#x} bytes; the loader would fault writing it",
                        relocation_type_name(typ),
                        block.page_rva
                    ),
                ));
            }
            let at = rva as usize;
            match typ {
                IMAGE_REL_BASED_ABSOLUTE => {}
                IMAGE_REL_BASED_HIGH => {
                    let old = u16::from_le_bytes(image.load::<2>(at));
                    let value = (u32::from(old) << 16).wrapping_add(diff32);
                    image.store(at, &((value >> 16) as u16).to_le_bytes());
                }
                IMAGE_REL_BASED_LOW => {
                    let old = u16::from_le_bytes(image.load::<2>(at));
                    let value = (old as i16 as i32 as u32).wrapping_add(diff32);
                    image.store(at, &(value as u16).to_le_bytes());
                }
                IMAGE_REL_BASED_HIGHADJ => {
                    let Some(&(addend_type, addend_offset)) = entries.next() else {
                        return Err(RelocationApplyError::new(
                            block_index,
                            format!(
                                "an IMAGE_REL_BASED_HIGHADJ relocation at RVA {rva:#x} is the last entry of the block for page {:#x}: its addend is the entry after it, and there is none; ntdll would read the next block's header as the addend",
                                block.page_rva
                            ),
                        ));
                    };
                    let addend = (addend_type << 12) | addend_offset;
                    let old = u16::from_le_bytes(image.load::<2>(at));
                    // The addend is ZERO-extended: `Temp += (ULONG)(*++NextOffset)`
                    // in ntdll as shipped. The WRK's `ldrreloc.c` sign-extends it
                    // (`(LONG)(*(PSHORT)NextOffset)`, "careful with the sign
                    // extension"), and the first cut followed the WRK; the host's
                    // bytes for an addend of 0xf000 are one high-half unit above
                    // the sign-extended answer at both widths (measured
                    // 2026-09-19, `highadj_negative_addend`; fix round 1, B3).
                    let value = (u32::from(old) << 16)
                        .wrapping_add(u32::from(addend))
                        .wrapping_add(diff32)
                        .wrapping_add(0x8000);
                    image.store(at, &((value >> 16) as u16).to_le_bytes());
                    high_adj += 1;
                }
                IMAGE_REL_BASED_HIGHLOW => {
                    let old = u32::from_le_bytes(image.load::<4>(at));
                    image.store(at, &old.wrapping_add(diff32).to_le_bytes());
                }
                IMAGE_REL_BASED_DIR64 => {
                    let old = u64::from_le_bytes(image.load::<8>(at));
                    image.store(at, &old.wrapping_add(delta).to_le_bytes());
                }
                _ => unreachable!("refused above"),
            }
            sites.push(AppliedSite {
                rva,
                kind: RelocationKind::from_type(typ).expect("applied above, so in the set"),
            });
        }
        if high_adj > 0 {
            notes.push(LoadNote::HighAdjRelocation {
                page_rva: block.page_rva,
                count: high_adj,
            });
        }
    }
    Ok((sites, notes))
}

/// The name of a base relocation type, for an error message that has to be
/// actionable. Numbers that mean different things on different machines
/// name every meaning rather than guess one from the image's `Machine`.
pub fn relocation_type_name(typ: u16) -> &'static str {
    match typ {
        0 => "IMAGE_REL_BASED_ABSOLUTE",
        1 => "IMAGE_REL_BASED_HIGH",
        2 => "IMAGE_REL_BASED_LOW",
        3 => "IMAGE_REL_BASED_HIGHLOW",
        4 => "IMAGE_REL_BASED_HIGHADJ (consumes a second table entry as its addend)",
        5 => "IMAGE_REL_BASED_MIPS_JMPADDR / ARM_MOV32 / RISCV_HIGH20",
        7 => "IMAGE_REL_BASED_THUMB_MOV32 / RISCV_LOW12I",
        8 => "IMAGE_REL_BASED_RISCV_LOW12S / LOONGARCH32_MARK_LA",
        9 => "IMAGE_REL_BASED_MIPS_JMPADDR16 / IA64_IMM64",
        10 => "IMAGE_REL_BASED_DIR64",
        _ => "an unnamed type",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Buffer {
        bytes: Vec<u8>,
        directory: Option<(u32, u32)>,
    }

    impl RelocationSource for Buffer {
        fn image_bytes(&self) -> &[u8] {
            &self.bytes
        }
        fn relocation_directory(&self) -> Option<(u32, u32)> {
            self.directory
        }
    }

    fn table(blocks: &[(u32, u32, &[u16])], trailing: &[u8]) -> Buffer {
        let mut bytes = vec![0u8; 0x100];
        for &(page, size, entries) in blocks {
            bytes.extend_from_slice(&page.to_le_bytes());
            bytes.extend_from_slice(&size.to_le_bytes());
            for entry in entries {
                bytes.extend_from_slice(&entry.to_le_bytes());
            }
        }
        bytes.extend_from_slice(trailing);
        let size = bytes.len() as u32 - 0x100;
        bytes.resize(0x1000, 0);
        Buffer {
            bytes,
            directory: Some((0x100, size)),
        }
    }

    /// The Engine.dll shape: `0xa` and `0x12`, one and five entries.
    #[test]
    fn an_unaligned_block_is_read_by_the_loaders_count_and_named() {
        let source = table(
            &[
                (0xb2000, 0xa, &[0x3010]),
                (0x2f5d000, 0x12, &[0x3000, 0x3004, 0x3008, 0x300c, 0x3010]),
            ],
            &[],
        );
        let (blocks, notes) = relocation_blocks_of(&source).unwrap();
        assert_eq!(blocks.len(), 2);
        assert_eq!(blocks[0].entries, vec![(3, 0x10)]);
        assert_eq!(blocks[1].entries.len(), 5);
        assert_eq!(
            notes.iter().map(LoadNote::code).collect::<Vec<_>>(),
            vec!["PE1001", "PE1001"]
        );
    }

    /// The host refuses a zero `SizeOfBlock` (measured), so this does too;
    /// `PE1002` is reserved and never emitted.
    #[test]
    fn a_zero_size_of_block_is_refused_by_name_as_the_host_refuses_it() {
        let source = table(&[(0x1000, 0xc, &[0x3010, 0]), (0, 0, &[])], &[0xff; 8]);
        let error = relocation_blocks_of(&source).unwrap_err().to_string();
        assert!(
            error.contains("offset 0xc") && error.contains("SizeOfBlock 0x0"),
            "{error}"
        );
        // And the directory's declared size is honoured exactly: the same
        // table cut off before the zero block is one block and no note.
        let source = table(&[(0x1000, 0xc, &[0x3010, 0])], &[]);
        let (blocks, notes) = relocation_blocks_of(&source).unwrap();
        assert_eq!(blocks.len(), 1);
        assert!(notes.is_empty());
    }

    #[test]
    fn a_block_smaller_than_its_header_or_past_the_directory_is_refused_by_name() {
        let source = table(&[(0x1000, 4, &[])], &[]);
        let error = relocation_blocks_of(&source).unwrap_err().to_string();
        assert!(
            error.contains("SizeOfBlock 0x4") && error.contains("8-byte header"),
            "{error}"
        );

        let source = table(&[(0x1000, 0x40, &[0x3010])], &[]);
        let error = relocation_blocks_of(&source).unwrap_err().to_string();
        assert!(
            error.contains("SizeOfBlock 0x40")
                && error.contains("only 0xa byte(s)")
                && error.contains("would underflow"),
            "{error}"
        );
    }

    /// ntdll's walk, mirrored (fix round 1, B2, measured on the host by
    /// `size_of_block_9` and `trailing_four_bytes`): the pointer moves by
    /// `8 + 2 * count`, the count by the declared `SizeOfBlock`. A block of
    /// 9 bytes reads zero entries and the next header at +8, not +9; a
    /// residue below a header after the last block is refused by name.
    #[test]
    fn the_walk_moves_by_what_it_read_and_counts_what_was_declared() {
        // Block A: SizeOfBlock 9, no entries. Block B starts at A + 8 and
        // holds one HIGHLOW; one trailing byte makes the declared size
        // 8 + 10 + 1 = 19 = 9 + 10 exactly.
        let source = table(&[(0x1000, 9, &[]), (0x2000, 0xa, &[0x3010])], &[0]);
        let (blocks, notes) = relocation_blocks_of(&source).unwrap();
        assert_eq!(
            blocks,
            vec![
                RelocationBlock {
                    page_rva: 0x1000,
                    size_of_block: 9,
                    entries: vec![],
                },
                RelocationBlock {
                    page_rva: 0x2000,
                    size_of_block: 0xa,
                    entries: vec![(3, 0x10)],
                },
            ]
        );
        assert_eq!(notes.len(), 2, "both blocks are unaligned: {notes:?}");

        // The same two blocks with no trailing byte: the count reaches 9
        // after A and B's 0xa would take it below zero.
        let source = table(&[(0x1000, 9, &[]), (0x2000, 0xa, &[0x3010])], &[]);
        let error = relocation_blocks_of(&source).unwrap_err().to_string();
        assert!(
            error.contains("SizeOfBlock 0xa") && error.contains("only 0x9 byte(s)"),
            "{error}"
        );

        // Four bytes after the last block, inside the declared size.
        let source = table(&[(0x1000, 0xa, &[0x3010])], &[0; 4]);
        let error = relocation_blocks_of(&source).unwrap_err().to_string();
        assert!(
            error.contains("4 byte(s) left after its last block") && error.contains("offset 0xa"),
            "{error}"
        );
    }

    #[test]
    fn a_directory_outside_the_image_is_refused() {
        let source = Buffer {
            bytes: vec![0; 0x1000],
            directory: Some((0xff0, 0x20)),
        };
        assert!(relocation_blocks_of(&source).is_err());
        let source = Buffer {
            bytes: vec![0; 0x1000],
            directory: Some((0xfff_fff0, 0x20)),
        };
        assert!(relocation_blocks_of(&source).is_err());
    }

    /// `ntdll`'s arithmetic per type, on known bytes and a known delta.
    #[test]
    fn every_type_is_applied_with_ntdlls_arithmetic() {
        let delta = 0x0000_0001_0001_0000u64;
        let mut image = vec![0u8; 0x40];
        image[0..8].copy_from_slice(&0x1_4000_1000u64.to_le_bytes());
        image[8..12].copy_from_slice(&0x1000_1000u32.to_le_bytes());
        image[12..14].copy_from_slice(&0x1000u16.to_le_bytes()); // HIGH
        image[16..18].copy_from_slice(&0x1000u16.to_le_bytes()); // LOW
        image[20..22].copy_from_slice(&0x1000u16.to_le_bytes()); // HIGHADJ, addend 0x1234
        image[24..26].copy_from_slice(&0x1000u16.to_le_bytes()); // HIGHADJ, addend -0x1234
        let blocks = vec![RelocationBlock {
            page_rva: 0,
            size_of_block: 8 + 2 * 8,
            entries: vec![
                (10, 0),
                (3, 8),
                (1, 12),
                (2, 16),
                (4, 20),
                (0x1234 >> 12, 0x1234 & 0xfff),
                (4, 24),
                (0xedcc >> 12, 0xedcc & 0xfff),
            ],
        }];
        let (sites, notes) = apply_relocations_recording(&mut image, &blocks, delta, true).unwrap();
        assert_eq!(
            u64::from_le_bytes(image[0..8].try_into().unwrap()),
            0x1_4001_1000 + 0x1_0000_0000
        );
        assert_eq!(
            u32::from_le_bytes(image[8..12].try_into().unwrap()),
            0x1001_1000
        );
        // HIGH: (0x1000 << 16) + 0x10000 = 0x10010000 -> 0x1001
        assert_eq!(
            u16::from_le_bytes(image[12..14].try_into().unwrap()),
            0x1001
        );
        // LOW: sign-extended 0x1000 + 0x10000 -> low half unchanged
        assert_eq!(
            u16::from_le_bytes(image[16..18].try_into().unwrap()),
            0x1000
        );
        // HIGHADJ: (0x1000 << 16) + 0x1234 + 0x10000 + 0x8000 = 0x1001_9234 -> 0x1001
        assert_eq!(
            u16::from_le_bytes(image[20..22].try_into().unwrap()),
            0x1001
        );
        // HIGHADJ with an addend above 0x7fff, ZERO-extended as the host does
        // it (measured 2026-09-19, `highadj_negative_addend`, both widths):
        // 0x1000_0000 + 0xedcc + 0x10000 + 0x8000 = 0x1002_6dcc -> 0x1002.
        // Sign-extended it would be 0x1001_6dcc -> 0x1001, the WRK's answer
        // and the first cut's, which the host's bytes overruled.
        assert_eq!(
            u16::from_le_bytes(image[24..26].try_into().unwrap()),
            0x1002
        );
        assert_eq!(
            sites.len(),
            6,
            "the two addend entries are consumed, not sites"
        );
        assert_eq!(
            notes,
            vec![LoadNote::HighAdjRelocation {
                page_rva: 0,
                count: 2
            }]
        );
    }

    /// The `+0x8000` is what makes a HIGHADJ round rather than truncate: an
    /// addend of `0x8000` on its own carries into the high half.
    #[test]
    fn highadj_rounds_through_the_addend() {
        let mut image = vec![0u8; 4];
        image[0..2].copy_from_slice(&0x1000u16.to_le_bytes());
        let blocks = vec![RelocationBlock {
            page_rva: 0,
            size_of_block: 12,
            entries: vec![(4, 0), (0x7fff >> 12, 0x7fff & 0xfff)],
        }];
        apply_relocations(&mut image, &blocks, 0x1, false).unwrap();
        // 0x1000_0000 + 0x7fff + 1 + 0x8000 = 0x1001_0000 -> 0x1001
        assert_eq!(u16::from_le_bytes(image[0..2].try_into().unwrap()), 0x1001);
    }

    #[test]
    fn an_unknown_type_a_target_outside_and_a_dangling_highadj_are_refused_by_name() {
        let mut image = vec![0u8; 0x20];
        let block = |entries: Vec<(u16, u16)>| {
            vec![RelocationBlock {
                page_rva: 0,
                size_of_block: 8 + 2 * entries.len() as u32,
                entries,
            }]
        };
        let error = apply_relocations(&mut image, &block(vec![(0xb, 0)]), 1, true)
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("type 11") && error.contains("NULL"),
            "{error}"
        );
        let error = apply_relocations(&mut image, &block(vec![(10, 0x1c)]), 1, true)
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("outside this image") && error.contains("0x1c"),
            "{error}"
        );
        let error = apply_relocations(&mut image, &block(vec![(4, 0)]), 1, true)
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("HIGHADJ") && error.contains("last entry"),
            "{error}"
        );
        // A type 9 at the preferred base is still refused when applied.
        let error = apply_relocations(&mut image, &block(vec![(9, 0)]), 0, true)
            .unwrap_err()
            .to_string();
        assert!(error.contains("IA64_IMM64"), "{error}");
    }

    #[test]
    fn absolute_entries_write_nothing_and_are_still_sites() {
        let mut image = vec![0xaau8; 0x10];
        let blocks = vec![RelocationBlock {
            page_rva: 0,
            size_of_block: 12,
            entries: vec![(0, 0), (0, 4)],
        }];
        let (sites, notes) =
            apply_relocations_recording(&mut image, &blocks, 0x1000, true).unwrap();
        assert_eq!(image, vec![0xaau8; 0x10]);
        assert_eq!(sites.len(), 2);
        assert!(notes.is_empty());
    }

    /// A directory as bytes, with an entry ceiling that is not half the
    /// buffer: the walk's bound, proved without a PE.
    struct Capped {
        bytes: Vec<u8>,
        directory: (u32, u32),
        limit: usize,
        cut: bool,
    }

    impl DirectoryBytes for Capped {
        fn directory(&self) -> Option<(u32, u32)> {
            Some(self.directory)
        }
        fn image_len(&self) -> usize {
            self.bytes.len()
        }
        fn read_into(&self, rva: usize, into: &mut [u8]) {
            into.copy_from_slice(&self.bytes[rva..rva + into.len()]);
        }
        fn site_limit(&self) -> usize {
            self.limit
        }
        fn cut_sites(&self) -> bool {
            self.cut
        }
    }

    /// One block of `entries` at RVA 0x20, in a buffer long enough to hold it.
    fn capped(entries: &[u16], limit: usize, cut: bool) -> Capped {
        let mut bytes = vec![0u8; 0x20];
        let size = 8 + 2 * entries.len() as u32;
        bytes.extend_from_slice(&0x1000u32.to_le_bytes());
        bytes.extend_from_slice(&size.to_le_bytes());
        for entry in entries {
            bytes.extend_from_slice(&entry.to_le_bytes());
        }
        let directory = (0x20, size);
        Capped {
            bytes,
            directory,
            limit,
            cut,
        }
    }

    fn listed(blocks: &[RelocationBlock]) -> usize {
        blocks.iter().map(|block| block.entries.len()).sum()
    }

    /// Past the ceiling the walk refuses and keeps only the blocks it
    /// finished, which list at most the ceiling.
    #[test]
    fn entries_past_the_file_are_refused_without_being_stored() {
        let source = capped(&[0x3000; 10], 4, false);
        let error = relocation_blocks_walk(&source).unwrap_err();
        assert!(matches!(
            error.refusal,
            RelocationRefusal::SitesPastFile { limit: 4 }
        ));
        assert!(listed(&error.blocks) <= 4, "{}", listed(&error.blocks));
        assert!(error.reason.contains("two bytes"));
    }

    /// A lenient load keeps the ceiling's entries and stops. The rest are
    /// not stored, and the walk's answer says so: its last note is the cut,
    /// with the ceiling, the entries kept and the entries of the cut block
    /// left undecoded — the public walks (`relocation_blocks_typed`,
    /// `relocation_blocks`) return these notes as they are, so the cut
    /// reaches their callers (task R26.1: before it, only a moved
    /// `PeImage`'s diagnostics named it).
    #[test]
    fn a_lenient_walk_stops_at_the_ceiling_and_names_the_cut() {
        let source = capped(&[0x3000; 10], 4, true);
        let (blocks, notes) = relocation_blocks_walk(&source).unwrap();
        assert_eq!(listed(&blocks), 4);
        let cut: Vec<&LoadNote> = notes
            .iter()
            .filter(|note| note.code() == crate::diagnostics::RELOCATION_SITES_CAPPED)
            .collect();
        assert_eq!(cut.len(), 1, "{notes:?}");
        assert_eq!(
            notes.last(),
            Some(&LoadNote::RelocationSitesCapped {
                limit: 4,
                kept: 4,
                omitted: 6,
            })
        );
    }

    /// A `HIGHADJ` that is the last entry of its block has no addend, so it
    /// needs no room for one (R26 fix round 1, I1): four entries fit under a
    /// ceiling of four. The walk lists all four, strict or lenient, with no
    /// `PE0134`, and the defect is refused by name where it is, when the
    /// block is applied: the dangling `HIGHADJ`. Before the fix the strict
    /// walk refused `SitesPastFile` and the lenient one dropped the
    /// `HIGHADJ` under a false `PE0134 { kept: 3, omitted: 1 }`, so a moved
    /// lenient load that must refuse succeeded.
    #[test]
    fn a_highadj_ending_its_block_takes_no_room_for_an_addend_it_does_not_have() {
        let entries = [0, 0, 0, 0x4000];
        for cut in [false, true] {
            let (blocks, notes) = relocation_blocks_walk(&capped(&entries, 4, cut))
                .unwrap_or_else(|error| panic!("cut {cut}: {}", error.reason));
            assert_eq!(listed(&blocks), 4, "cut {cut}");
            assert!(notes.is_empty(), "cut {cut}: {notes:?}");
            let mut image = vec![0u8; 0x2000];
            let error = apply_relocations(&mut image, &blocks, 0x1_0000, true)
                .unwrap_err()
                .to_string();
            assert!(
                error.contains("HIGHADJ") && error.contains("last entry"),
                "cut {cut}: {error}"
            );
        }
    }

    /// A walk that reaches the directory's end carries no cut note, lenient
    /// or not.
    #[test]
    fn a_walk_under_its_ceiling_names_no_cut() {
        for cut in [false, true] {
            let (blocks, notes) = relocation_blocks_walk(&capped(&[0x3000; 4], 4, cut)).unwrap();
            assert_eq!(listed(&blocks), 4);
            assert!(notes.is_empty(), "{notes:?}");
        }
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig { cases: 64, ..Default::default() })]

        /// Whatever the directory's bytes and the ceiling, a strict walk
        /// either lists every entry or refuses, and never lists more than
        /// the ceiling. A lenient walk over the same bytes never refuses
        /// for the ceiling: it names a cut exactly where the strict walk
        /// refuses, and the cut's numbers are what it listed and left.
        #[test]
        fn a_walk_never_lists_more_entries_than_its_ceiling(
            entries in proptest::collection::vec(proptest::prelude::any::<u16>(), 0..64),
            limit in 0usize..24,
        ) {
            let capped_note = |notes: &[LoadNote]| {
                notes
                    .iter()
                    .filter(|note| matches!(note, LoadNote::RelocationSitesCapped { .. }))
                    .cloned()
                    .collect::<Vec<_>>()
            };
            let strict = relocation_blocks_walk(&capped(&entries, limit, false));
            let lenient = relocation_blocks_walk(&capped(&entries, limit, true));
            let (lenient_blocks, lenient_notes) = lenient.map_err(|error| {
                proptest::test_runner::TestCaseError::fail(format!(
                    "a lenient walk refused: {}",
                    error.reason
                ))
            })?;
            proptest::prop_assert!(listed(&lenient_blocks) <= limit);
            let cut = capped_note(&lenient_notes);
            match strict {
                Ok((blocks, notes)) => {
                    let n = listed(&blocks);
                    proptest::prop_assert!(n <= limit);
                    proptest::prop_assert_eq!(n, entries.len());
                    proptest::prop_assert!(capped_note(&notes).is_empty());
                    proptest::prop_assert!(cut.is_empty(), "{:?}", cut);
                    proptest::prop_assert_eq!(&lenient_blocks, &blocks);
                }
                Err(error) => {
                    let past_file = matches!(
                        error.refusal,
                        RelocationRefusal::SitesPastFile { .. }
                    );
                    proptest::prop_assert!(past_file);
                    proptest::prop_assert!(entries.len() > limit);
                    proptest::prop_assert!(listed(&error.blocks) <= limit);
                    let kept = listed(&lenient_blocks);
                    proptest::prop_assert_eq!(
                        cut,
                        vec![LoadNote::RelocationSitesCapped {
                            limit: limit as u32,
                            kept: kept as u32,
                            omitted: (entries.len() - kept) as u64,
                        }]
                    );
                    let cut_is_last = matches!(
                        lenient_notes.last(),
                        Some(LoadNote::RelocationSitesCapped { .. })
                    );
                    proptest::prop_assert!(cut_is_last, "{:?}", lenient_notes);
                }
            }
        }
    }
}
