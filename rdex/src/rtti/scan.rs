//! The module view every scanner reads through — one shape over a
//! [`PeImage`] and over a module mapped in guest memory — the slot walk
//! every ABI shares, the diagnostics sink with its per-code cap, and the
//! orchestration: discover every ABI's headers first, then walk slots with
//! the union of headers as the stop set, then sort by VA.
//!
//! # One body for the module (task ARCH-AUDIT-3d)
//!
//! [`Module::from_source`] builds the module from any
//! [`ModuleSource`](crate::module_source::ModuleSource): the section table,
//! the bytes and the header facts through the source, every byte by the
//! module source's one rule for holes, and the three directories a door
//! reads through its own context ([`DoorReads`]: the file door's
//! [`ParsedImage`], the memory door's readers over the memory). Until this
//! task the memory door had a body of its own: it read the section table and
//! the pages itself, and loaded the module's pages a second time as a
//! [`PeImage`] for the Guard CF table, the base relocations and the imports
//! — a third import path whose failure lost the first two facts in silence.

use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::ops::{Deref, Range};
use std::sync::Arc;

use remu64::memory::MemoryTrait;

use super::{
    Abi, Class, ClassHierarchy, PeRttiError, RecoverOptions, Slot, SlotKind, SymbolLookup,
    TypeDescriptor, TypeInfo, VTable, VTableEnd, VTableId, Vtt,
};
use crate::byte_source::{Chunk, Chunks};
use crate::cancel::{self, Checkpoint};
use crate::diagnostics::{self, Diagnostics, Refusal, Severity};
use crate::limits::{
    MAX_HIERARCHY_PATH_DEPTH, MAX_RTTI_CLASSES, MAX_RTTI_DIAGNOSTICS_PER_CODE,
    MAX_RTTI_NAME_LENGTH, MAX_RTTI_SLOTS_PER_IMAGE, MAX_RTTI_VTABLES, MAX_VTABLE_SLOTS,
};
use crate::module_source::{
    MappedModule, ModuleSection, ModuleSource, RvaBytes, first_absent, read_rva,
};
use crate::parsed_image::ParsedImage;
use crate::pe_exception::{PeRuntimeFunction, lookup_runtime_function};
use crate::pe_image::{MACHINE_AMD64, MACHINE_I386, PeImage};
use crate::pe_imports::{ImportNote, PeImport};
use crate::pe_relocations::{DirectoryBytes, RelocationBlock};

/// `IMAGE_SCN_CNT_UNINITIALIZED_DATA`.
const SCN_UNINITIALIZED: u32 = 0x0000_0080;
/// `IMAGE_SCN_MEM_DISCARDABLE`.
const SCN_DISCARDABLE: u32 = 0x0200_0000;
/// `IMAGE_SCN_MEM_EXECUTE`.
const SCN_EXECUTE: u32 = 0x2000_0000;
/// `IMAGE_SCN_MEM_READ`.
const SCN_READ: u32 = 0x4000_0000;
/// `IMAGE_SCN_MEM_WRITE`.
const SCN_WRITE: u32 = 0x8000_0000;
/// `IMAGE_DIRECTORY_ENTRY_BASERELOC`.
const DIRECTORY_BASERELOC: usize = 5;
/// `IMAGE_DIRECTORY_ENTRY_EXPORT`.
const DIRECTORY_EXPORT: usize = 0;
/// `IMAGE_DIRECTORY_ENTRY_IMPORT`.
const DIRECTORY_IMPORT: usize = 1;
/// `sizeof(IMAGE_EXPORT_DIRECTORY)`.
const EXPORT_DIRECTORY_SIZE: u32 = 40;
/// `sizeof(IMAGE_IMPORT_DESCRIPTOR)`.
const IMPORT_DESCRIPTOR_SIZE: u32 = 20;

/// The sentence for data directory `index` of `source` when a byte the
/// source does not hold lies in its first `head` bytes (all of it when
/// `head` is `None`); `None` when they are held, or the slot is empty.
///
/// The one body asks this before it reads a directory through a door (task
/// ARCH-AUDIT-3d): a door whose reader reads an image's zero fill as bytes
/// (the import and export readers' file doors over an image read back out
/// of memory, until task 3b) would answer from zeros, and the memory door
/// would refuse — one rule, the source's, for both. Only the head the
/// directory's own walk starts with is asked where the declared size is
/// not the walk's bound (the import walk runs to its null descriptor; the
/// export directory's size bounds the forwarders, not the table); the
/// relocation walk is bound by the size, so all of it is asked.
fn directory_not_held<S: ModuleSource + ?Sized>(
    source: &S,
    index: usize,
    head: Option<u32>,
    what: &str,
) -> Option<String> {
    let (rva, size) = source.directory(index).ok().flatten()?;
    let len = head.map_or(size, |head| head.min(size));
    let absent = first_absent(source, rva, u64::from(len))?;
    Some(format!(
        "{what} at RVA {rva:#x} is not all held: RVA {absent:#x} is not: {}",
        source.hole_reason(absent as u32, 1, absent)
    ))
}

/// A range of a section the source does not hold, joined to the range
/// before it when the two touch (task FUZZ-F1 round 1: one entry per page
/// was 9.3 MiB for a section header claiming a gigabyte of a dump that held
/// two pages).
fn note_missing(missing: &mut Vec<(String, u32, u32)>, section: &str, at: u32, len: u32) {
    match missing.last_mut() {
        Some((name, start, length)) if name == section && *start + *length == at => {
            *length += len;
        }
        _ => missing.push((section.to_string(), at, len)),
    }
}

/// Whether the headers carry a Rich block whose key verifies, looked for
/// where `pe_rich` looks in a file: from the image's start to `e_lfanew`,
/// at most [`MAX_RICH_HEADER_SCAN`](crate::limits::MAX_RICH_HEADER_SCAN)
/// bytes (task ARCH-AUDIT-3d, E6: the memory door read a fixed 0x400 bytes
/// and missed a block past them). A byte of that window the source does not
/// hold is the refusal's sentence: the answer is then not known.
fn rich_verified_of<S: ModuleSource + ?Sized>(source: &S) -> Result<bool, String> {
    let mut e_lfanew = [0u8; 4];
    read_rva(source, 0x3c, &mut e_lfanew).map_err(|hole| hole.reason)?;
    let end = u64::from(u32::from_le_bytes(e_lfanew))
        .min(source.byte_len())
        .min(crate::limits::MAX_RICH_HEADER_SCAN as u64);
    let window = match source.slice(0, end) {
        Ok(window) => Cow::Borrowed(window),
        // Grown as the source hands the bytes out: `e_lfanew` is a number
        // the file declares (held to MAX_RICH_HEADER_SCAN above).
        Err(_) => {
            let mut window = Vec::new();
            for chunk in Chunks::new(source, 0, end) {
                match chunk {
                    Chunk::Held(bytes) => window.extend_from_slice(&bytes),
                    Chunk::Zero(zeros) | Chunk::Unmapped(zeros) | Chunk::Truncated(zeros) => {
                        window.extend(std::iter::repeat_n(0u8, zeros as usize));
                    }
                    _ => {
                        let at = window.len() as u64;
                        return Err(source.hole_reason(at as u32, 1, at));
                    }
                }
            }
            Cow::Owned(window)
        }
    };
    Ok(crate::pe_rich::read_rich_header(&window).is_some_and(|rich| rich.checksum_ok))
}

// ===========================================================================
// Sections
// ===========================================================================

/// One section as the scanners see it: its bytes, its rights, and whether
/// it is one of the sections the data scan reads.
pub(crate) struct SectionView<'a> {
    pub name: String,
    pub rva: u32,
    /// The section's mapped extent, of which only the bytes present are
    /// held (task FUZZ-F1).
    pub bytes: SectionBytes<'a>,
    pub is_code: bool,
    /// Has bytes in the file (not `IMAGE_SCN_CNT_UNINITIALIZED_DATA`, a
    /// non-zero raw size).
    pub initialised: bool,
    /// Scanned for structures: readable, initialised, not discardable, not
    /// code (unless [`RecoverOptions::scan_code_sections`]).
    pub scanned: bool,
    /// `IMAGE_SCN_MEM_WRITE` (wave 6 task 6b: a pointer table says whether
    /// it lies in a writable section — critique item 42).
    pub writable: bool,
}

impl SectionView<'_> {
    pub fn end_rva(&self) -> u32 {
        self.rva.saturating_add(self.bytes.len() as u32)
    }
}

/// A section's bytes as the scanners read them (task FUZZ-F1): `len` bytes
/// — the section's mapped extent, which its header declares — of which only
/// the segments are held, `(offset, bytes)` ascending and disjoint (two may
/// touch); every other byte is zero. Until task FUZZ-F1 a view held the whole
/// extent: over a dump module whose section header claimed a gigabyte, a
/// gigabyte of zeros, touched page by page.
///
/// It reads as the flat extent did: [`len`](Self::len), indexing,
/// [`get`](Self::get), and [`words`] and [`find_all`] give every answer the
/// flat bytes gave, without visiting zero fill a scan cannot find anything
/// in.
pub(crate) struct SectionBytes<'a> {
    len: usize,
    segments: Vec<(usize, Segment<'a>)>,
}

/// One segment's bytes: borrowed from the module source — an image's run,
/// a region a memory lends (every section claiming it borrows it, so 4,096
/// section headers over one 16 KiB region of a dump are one copy: task
/// FUZZ-F1 fix round 1, addendum 3) — owned, or a range of pages read once
/// and shared.
pub(crate) enum Segment<'a> {
    /// Borrowed from the source, or owned.
    Cow(Cow<'a, [u8]>),
    /// `range` of pages read once. Built by tests since task ARCH-AUDIT-3d,
    /// which reads every section through the module source.
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "the code scan's tests build a shared segment")
    )]
    Shared(Arc<Vec<u8>>, Range<usize>),
}

impl<'a> From<Cow<'a, [u8]>> for Segment<'a> {
    fn from(bytes: Cow<'a, [u8]>) -> Self {
        Segment::Cow(bytes)
    }
}

impl Deref for Segment<'_> {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        match self {
            Segment::Cow(bytes) => bytes,
            Segment::Shared(pages, range) => &pages[range.clone()],
        }
    }
}

/// What a cancelled read hands its graveyard: the buffers its segments
/// owned, and its shares of pages read once.
pub(crate) type Buried = (Vec<Vec<u8>>, Vec<Arc<Vec<u8>>>);

/// How many words of zero fill a scan of words reads on each side of the
/// bytes held: the widest pattern a scanner matches over consecutive words
/// that may begin or end in zero fill is the Rust vtable header's three
/// words, `{ drop, size, align }`, whose `drop` and `size` may be zero.
const HALO_WORDS: usize = 2;

static ZERO_BYTE: u8 = 0;

impl<'a> SectionBytes<'a> {
    /// `len` bytes holding `segments` (each inside `0..len`, ascending,
    /// disjoint; empty ones dropped).
    pub fn new(len: usize, mut segments: Vec<(usize, Segment<'a>)>) -> Self {
        segments.retain(|(_, bytes)| !bytes.is_empty());
        debug_assert!(segments.iter().all(|(at, b)| at + b.len() <= len));
        debug_assert!(segments.windows(2).all(|w| w[0].0 + w[0].1.len() <= w[1].0));
        SectionBytes { len, segments }
    }

    /// Every byte held: `bytes` as the whole extent (a test's section).
    #[cfg(test)]
    pub fn whole(bytes: Cow<'a, [u8]>) -> Self {
        SectionBytes::new(bytes.len(), vec![(0, Segment::Cow(bytes))])
    }

    /// The extent's length: the section's mapped size, as the flat bytes'
    /// length was.
    pub fn len(&self) -> usize {
        self.len
    }

    /// The segments held.
    pub fn segments(&self) -> &[(usize, Segment<'a>)] {
        &self.segments
    }

    /// The segments' bytes, for a cancelled read to hand to its graveyard.
    pub fn into_owned_segments(self, buried: &mut Buried) {
        for (_, bytes) in self.segments {
            match bytes {
                Segment::Cow(Cow::Owned(bytes)) => buried.0.push(bytes),
                Segment::Cow(Cow::Borrowed(_)) => {}
                Segment::Shared(pages, _) => buried.1.push(pages),
            }
        }
    }

    /// The index of the first segment that ends after `at`.
    fn first_ending_after(&self, at: usize) -> usize {
        self.segments
            .partition_point(|(start, b)| start + b.len() <= at)
    }

    /// The segment holding `at`, as `(start, bytes)`.
    fn segment_at(&self, at: usize) -> Option<(usize, &[u8])> {
        let (start, bytes) = self.segments.get(self.first_ending_after(at))?;
        (*start <= at).then_some((*start, &**bytes))
    }

    /// Copy the bytes at `at` into `into`, zero where nothing is held;
    /// `false`, `into` untouched, past the end.
    pub fn read(&self, at: usize, into: &mut [u8]) -> bool {
        let Some(end) = at.checked_add(into.len()).filter(|&end| end <= self.len) else {
            return false;
        };
        into.fill(0);
        let first = self.first_ending_after(at);
        for (start, bytes) in &self.segments[first..] {
            if *start >= end {
                break;
            }
            let from = at.max(*start);
            let to = end.min(start + bytes.len());
            into[from - at..to - at].copy_from_slice(&bytes[from - start..to - start]);
        }
        true
    }

    /// The bytes of `range`: borrowed when a segment holds it all, and
    /// assembled otherwise — a range of zero fill, or across a segment's
    /// edge. `None` past the end. The caller bounds the range: every caller
    /// here asks for a structure, an instruction window or a table under a
    /// ceiling.
    pub fn get(&self, range: Range<usize>) -> Option<Cow<'_, [u8]>> {
        if range.start > range.end || range.end > self.len {
            return None;
        }
        if let Some((start, bytes)) = self.segment_at(range.start)
            && range.end <= start + bytes.len()
        {
            return Some(Cow::Borrowed(
                &bytes[range.start - start..range.end - start],
            ));
        }
        let mut out = vec![0u8; range.len()];
        self.read(range.start, &mut out);
        Some(Cow::Owned(out))
    }

    /// The byte ranges a scan of `width`-byte words reads: each segment
    /// widened to whole words and by [`HALO_WORDS`] words each side, joined
    /// where they meet, clipped to the extent's whole words. A word outside
    /// them is zero and at least `HALO_WORDS` words from any byte held.
    pub fn word_spans(&self, width: usize) -> WordSpans {
        let words_end = self.len / width * width;
        let halo = HALO_WORDS * width;
        let mut spans: Vec<Range<usize>> = Vec::new();
        for (start, bytes) in &self.segments {
            let from = (start / width * width).saturating_sub(halo);
            let to = (start + bytes.len())
                .next_multiple_of(width)
                .saturating_add(halo)
                .min(words_end);
            if from >= to {
                continue;
            }
            match spans.last_mut() {
                Some(last) if from <= last.end => last.end = last.end.max(to),
                _ => spans.push(from..to),
            }
        }
        WordSpans { spans }
    }

    /// The word of `width` bytes at `at`, inside the extent.
    fn word(&self, at: usize, width: usize) -> u64 {
        let mut raw = [0u8; 8];
        match self.segment_at(at) {
            Some((start, bytes)) if at + width <= start + bytes.len() => {
                raw[..width].copy_from_slice(&bytes[at - start..at - start + width]);
            }
            _ => {
                self.read(at, &mut raw[..width]);
            }
        }
        u64::from_le_bytes(raw)
    }
}

/// The byte ranges [`words`] reads of a section, ascending
/// ([`SectionBytes::word_spans`]).
pub(crate) struct WordSpans {
    spans: Vec<Range<usize>>,
}

impl WordSpans {
    /// How many bytes the words cover: the bytes held and their halo.
    pub fn len(&self) -> usize {
        self.spans.iter().map(Range::len).sum()
    }

    /// The offset of the `index`-th word [`words`] yields at `width`.
    pub fn offset_of(&self, index: usize, width: usize) -> usize {
        let mut left = index * width;
        for span in &self.spans {
            if left < span.len() {
                return span.start + left;
            }
            left -= span.len();
        }
        self.spans.last().map_or(0, |span| span.end) + left
    }
}

impl std::ops::Index<usize> for SectionBytes<'_> {
    type Output = u8;

    /// The byte at `at`, zero where nothing is held; panics past the end, as
    /// a slice does.
    fn index(&self, at: usize) -> &u8 {
        assert!(
            at < self.len,
            "index {at} past a section of {} bytes",
            self.len
        );
        match self.segment_at(at) {
            Some((start, bytes)) => &bytes[at - start],
            None => &ZERO_BYTE,
        }
    }
}

/// An import as the scanners need it: the name, the IAT slot's VA, and what
/// the slot holds (zero in a file that has not been bound; the resolved
/// address in a dump).
pub(crate) struct ImportSlot {
    pub library: String,
    pub name: String,
    pub slot_va: u64,
    pub value: u64,
}

/// The module: what both doors produce and every scanner reads.
pub(crate) struct Module<'a> {
    pub base: u64,
    pub is_64: bool,
    pub size_of_image: u32,
    pub sections: Vec<SectionView<'a>>,
    /// The exception directory, sorted by `begin` — x64 only.
    pub functions: Vec<PeRuntimeFunction>,
    /// Why the exception directory was refused, when it was — an empty
    /// `functions` then means "refused", not "absent" (task 6b review M-2).
    pub functions_refused: Option<String>,
    /// Exports by name → VA (forwarders excluded).
    pub exports: HashMap<String, u64>,
    /// Named imports, in descriptor order.
    pub imports: Vec<ImportSlot>,
    /// Why the import directory was refused by
    /// [`crate::pe_imports::read_pe_imports`], when it was — an empty
    /// `imports` then means "refused", not "none" (wave 6 task 11 fix
    /// round 1, I4).
    pub imports_refused: Option<String>,
    /// Import descriptors whose slots are not in `imports`, as the walk's
    /// notes: names the loader overwrote in a module read back from memory
    /// (R2 fix round 1, I1; `PE0120`), and the descriptor the chain ended
    /// at (task R38.2; `PE0121`).
    pub imports_unnamed: Vec<ImportNote>,
    /// `(section, rva, length)` ranges the source does not hold — a page a
    /// dump did not capture, on either door (task ARCH-AUDIT-3d: the file
    /// door over an image read back out of memory named none). Nothing is
    /// found in them, and a run that reaches one ends there
    /// ([`VTableEnd::NotRead`], `TableEnd::NotRead`).
    pub missing: Vec<(String, u32, u32)>,
    /// The same ranges as `(rva, end)`, sorted and joined, for
    /// [`Module::held`].
    pub holes: Vec<(u32, u32)>,
    /// The facts of the image the one body could not read, each a sentence
    /// for a `Degraded` `PE0046` entry: the Guard CF function table, the
    /// base relocations, the Rich header (task ARCH-AUDIT-3d, E6: they were
    /// lost in silence before).
    pub facts_refused: Vec<String>,
    /// `file` or `memory`, for the summary.
    pub source: &'static str,
    /// The image's headers carry a Rich block whose key verifies: the
    /// Microsoft linker wrote them (the Rust scan's provenance rule, task
    /// 6b review I-6).
    pub rich_verified: bool,
    /// Every RVA the `GuardCFFunctionTable` lists — the image's own list of
    /// address-taken functions — or `None` for an image without one (wave 6
    /// task 11b fix round 1, review I3: the slot walk stops at a word the
    /// table does not list, because a virtual function is always
    /// address-taken).
    pub guard_fids: Option<HashSet<u32>>,
    /// Every base-relocation site (`HIGHLOW`, `DIR64`) inside a code
    /// section, or `None` when the image states none (no directory, an
    /// empty or refused one): the code scan (task P2) takes an absolute
    /// address out of an instruction only where the loader would fix it up,
    /// so bytes a straight decode misreads (a jump table, data the linker
    /// put in `.text`) name nothing.
    pub code_relocations: Option<Vec<u32>>,
    /// The value of every relocated word outside the code sections that is an
    /// address of the image, sorted: a static object's vptr, a pointer to
    /// the next object. A slot run ends where one points (task P2: a
    /// constant-initialised singleton's vtable is named by no instruction,
    /// only by its object's relocated vptr).
    pub data_pointers: Vec<u64>,
}

/// What a door reads through its own context and hands the one body,
/// [`Module::from_source`] (task ARCH-AUDIT-3d): the exception directory,
/// the exports, the imports and the base relocation blocks. The file door
/// takes them from its [`ParsedImage`] — read once per context, or handed in
/// by the caller (task R1) — and the memory door from the readers' memory
/// doors. Each refusal comes back as its sentence.
pub(crate) trait DoorReads {
    /// `file` or `memory`: the summary's word, and the Itanium scan's rule
    /// for an import slot that holds zero (resolved in a dump, unbound in a
    /// file).
    fn source(&self) -> &'static str;
    /// The exception directory, as read.
    fn functions(&self) -> Result<Vec<PeRuntimeFunction>, String>;
    /// Exports by name → VA (forwarders excluded), or the reader's refusal.
    fn exports(&self) -> Result<HashMap<String, u64>, String>;
    /// `f` over the imports and the notes of the one import reader.
    fn with_imports<R>(
        &self,
        f: impl FnOnce(Result<(&[PeImport], &[ImportNote]), String>) -> R,
    ) -> R;
    /// The base relocation blocks, walked by `pe_relocations`' one walk.
    fn relocation_blocks(&self) -> Result<Vec<RelocationBlock>, String>;
}

/// The file door's reads: the context's.
pub(crate) struct FileReads<'p, 'a>(pub &'p ParsedImage<'a>);

impl DoorReads for FileReads<'_, '_> {
    fn source(&self) -> &'static str {
        "file"
    }

    fn functions(&self) -> Result<Vec<PeRuntimeFunction>, String> {
        match self.0.exception_directory() {
            Ok(functions) => Ok(functions.to_vec()),
            // The sentence the `anyhow` door gave, word for word.
            Err(error) => Err(format!("{:#}", anyhow::Error::from(error.clone()))),
        }
    }

    fn exports(&self) -> Result<HashMap<String, u64>, String> {
        self.0
            .exports()
            .map(|exports| crate::pe_exports::named_addresses(exports, self.0.image().base()))
            .map_err(|error| format!("{:#}", anyhow::Error::from(error.clone())))
    }

    fn with_imports<R>(
        &self,
        f: impl FnOnce(Result<(&[PeImport], &[ImportNote]), String>) -> R,
    ) -> R {
        f(self
            .0
            .imports_with_notes()
            .map_err(|error| format!("{:#}", anyhow::Error::from(error.clone()))))
    }

    fn relocation_blocks(&self) -> Result<Vec<RelocationBlock>, String> {
        crate::pe_relocations::relocation_blocks(self.0.image())
            .map(|(blocks, _)| blocks)
            .map_err(|error| format!("{error:#}"))
    }
}

/// The memory door's reads: each reader's memory door over the module
/// mapped at `base`, and the relocation walk over the module source.
pub(crate) struct MemoryReads<'m> {
    pub memory: &'m dyn MemoryTrait,
    pub module: &'m MappedModule<'m>,
}

impl DoorReads for MemoryReads<'_> {
    fn source(&self) -> &'static str {
        "memory"
    }

    fn functions(&self) -> Result<Vec<PeRuntimeFunction>, String> {
        crate::pe_exception::read_pe_exception_directory_from_memory(
            self.memory,
            self.module.base(),
        )
        .map_err(|error| format!("{error:#}"))
    }

    fn exports(&self) -> Result<HashMap<String, u64>, String> {
        let base = self.module.base();
        crate::pe_exports::read_pe_exports_from_memory(self.memory, base)
            .map(|exports| crate::pe_exports::named_addresses(&exports, base))
            .map_err(|error| format!("{error:#}"))
    }

    fn with_imports<R>(
        &self,
        f: impl FnOnce(Result<(&[PeImport], &[ImportNote]), String>) -> R,
    ) -> R {
        let listed = crate::pe_imports::read_pe_imports_from_memory_with_notes(
            self.memory,
            self.module.base(),
        )
        .map_err(|error| format!("{error:#}"));
        f(listed
            .as_ref()
            .map(|(imports, notes)| (&imports[..], &notes[..]))
            .map_err(Clone::clone))
    }

    fn relocation_blocks(&self) -> Result<Vec<RelocationBlock>, String> {
        crate::pe_relocations::relocation_blocks_walk(&SourceRelocations(self.module))
            .map(|(blocks, _)| blocks)
            .map_err(|error| error.reason)
    }
}

/// The base relocation directory of a module source, for
/// `pe_relocations`' one walk. The body reads it only once the whole
/// directory is held ([`Module::from_source`]), so `read_into` never meets
/// a byte the source does not hold. A module read out of memory is walked
/// as a lenient image is (`PeImage::from_mapped_memory`'s policy): a walk
/// past its site limit keeps what it listed.
struct SourceRelocations<'s, S: ModuleSource + ?Sized>(&'s S);

impl<S: ModuleSource + ?Sized> DirectoryBytes for SourceRelocations<'_, S> {
    fn directory(&self) -> Option<(u32, u32)> {
        self.0.directory(DIRECTORY_BASERELOC).ok().flatten()
    }

    fn image_len(&self) -> usize {
        usize::try_from(self.0.byte_len()).unwrap_or(usize::MAX)
    }

    fn read_into(&self, rva: usize, into: &mut [u8]) {
        if read_rva(self.0, rva as u32, into).is_err() {
            into.fill(0);
        }
    }

    /// Held, or zero fill, to the end of the page `rva` lies in: a page of
    /// zeros a memory lends is zero fill to the walk, as the image read back
    /// from that memory stored none of it (the walk lists no entry in zero
    /// fill — the `pe_image` target's `relocation-block-reaches-into-zero-fill`
    /// held 134 MB when a lent page of zeros was "held").
    fn stretch(&self, rva: usize) -> Option<(bool, usize)> {
        if let Some(end) = self
            .0
            .zero_fill_end(rva as u64)
            .filter(|&end| end > rva as u64)
        {
            return Some((false, usize::try_from(end).unwrap_or(usize::MAX)));
        }
        let page_end = (rva as u64 / ZERO_CHECK_PAGE + 1) * ZERO_CHECK_PAGE;
        let chunk = self.0.chunk_at(rva as u64, page_end - rva as u64);
        let end = rva.saturating_add(usize::try_from(chunk.len()).unwrap_or(usize::MAX));
        let held = match &chunk {
            Chunk::Held(bytes) => bytes.iter().any(|&b| b != 0),
            _ => false,
        };
        Some((held, end))
    }

    fn cut_sites(&self) -> bool {
        true
    }
}

/// Every RVA the source's `GuardCFFunctionTable` lists, or `None` when it
/// has none; `Err` with the reader's sentence when the reader refuses it
/// (task ARCH-AUDIT-3d: before, a refusal was `None` in silence — and an
/// image read back without the table's page read zeros, which are not
/// entries, so the table vanished). `checkpoint` is asked every
/// [`cancel::PER_ITEM`] inserts: `msedge.dll` lists 345,850, whose set took
/// 14–20 ms to build between two asks (fix round 4, measured).
fn guard_fids_of<S: ModuleSource + ?Sized>(
    source: &S,
    checkpoint: &Checkpoint<'_>,
) -> Result<Result<Option<HashSet<u32>>, String>, cancel::Cancelled> {
    use crate::pe_load_config::{GuardTable, guard_table_of};
    let entries = match guard_table_of(source, GuardTable::CfFunction) {
        Ok(entries) if entries.is_empty() => return Ok(Ok(None)),
        Ok(entries) => entries,
        Err(error) => return Ok(Err(format!("{error:#}"))),
    };
    let mut fids = HashSet::with_capacity(entries.len());
    let mut stride = checkpoint.stride(cancel::PER_ITEM);
    for entry in &entries {
        if stride.tick() {
            return Err(cancel::Cancelled);
        }
        fids.insert(entry.rva);
    }
    Ok(Ok(Some(fids)))
}

/// Where a slot run ends before its words say so: at another ABI's header
/// ([`VTableEnd::NextHeader`]), or at a word the code names as data or the
/// export table names ([`VTableEnd::Referenced`], task P2).
#[derive(Clone, Copy)]
pub(crate) struct Stops<'s> {
    pub headers: &'s HashSet<u64>,
    pub referenced: &'s HashSet<u64>,
}

/// What the base relocations say to the code scan (task P2).
#[derive(Default)]
pub(crate) struct RelocationFacts {
    /// Every `HIGHLOW` and `DIR64` site in a code section, or `None` when the
    /// image states none (no directory, a refused or an empty one) — see
    /// [`Module::code_relocations`].
    pub code_sites: Option<Vec<u32>>,
    /// The value of every relocated word outside the code sections that is
    /// an address of the image — see [`Module::data_pointers`].
    pub data_pointers: Vec<u64>,
}

/// [`RelocationFacts`] of `blocks` over `source`, whose code sections are
/// `sections`' executable ones. A relocated word the source does not hold
/// names nothing. Asked every [`cancel::PER_ITEM`] entries.
fn relocation_facts_of<S: ModuleSource + ?Sized>(
    source: &S,
    module: &Module<'_>,
    sections: &[ModuleSection],
    blocks: &[RelocationBlock],
    checkpoint: &Checkpoint<'_>,
) -> Result<RelocationFacts, cancel::Cancelled> {
    use crate::pe_relocations::{IMAGE_REL_BASED_DIR64, IMAGE_REL_BASED_HIGHLOW};
    let mut data_pointers = Vec::new();
    // The code sections as sorted, disjoint ranges, searched by halving: a
    // hostile table of many sections costs a logarithm per entry.
    let mut code: Vec<(u32, u32)> = sections
        .iter()
        .filter(|s| s.characteristics & SCN_EXECUTE != 0)
        .map(|s| (s.rva, s.rva.saturating_add(s.mapped_size)))
        .collect();
    code.sort_unstable();
    let mut merged: Vec<(u32, u32)> = Vec::new();
    for (from, to) in code {
        match merged.last_mut() {
            Some(last) if from <= last.1 => last.1 = last.1.max(to),
            _ => merged.push((from, to)),
        }
    }
    let (base, size_of_image) = (source.base(), u64::from(source.size_of_image()));
    let mut sites = Vec::new();
    let mut stride = checkpoint.stride(cancel::PER_ITEM);
    for block in blocks {
        for &(kind, offset) in &block.entries {
            if stride.tick() {
                return Err(cancel::Cancelled);
            }
            if kind != IMAGE_REL_BASED_HIGHLOW && kind != IMAGE_REL_BASED_DIR64 {
                continue;
            }
            let rva = block.page_rva.wrapping_add(u32::from(offset));
            let i = merged.partition_point(|&(from, _)| from <= rva);
            if i > 0 && rva < merged[i - 1].1 {
                sites.push(rva);
                continue;
            }
            let mut word = [0u8; 8];
            let width = if kind == IMAGE_REL_BASED_DIR64 { 8 } else { 4 };
            // The module's own bytes first — a section's segments, the
            // cheap read — and the source for a word no section holds.
            let va = base.wrapping_add(u64::from(rva));
            if !module.held(va, width as u64) {
                continue;
            }
            match module.bytes_at(va, width) {
                Some(bytes) => word[..width].copy_from_slice(&bytes),
                None => {
                    if read_rva(source, rva, &mut word[..width]).is_err() {
                        continue;
                    }
                }
            }
            let value = u64::from_le_bytes(word);
            if value.wrapping_sub(base) < size_of_image {
                data_pointers.push(value);
            }
        }
    }
    data_pointers.sort_unstable();
    data_pointers.dedup();
    sites.sort_unstable();
    sites.dedup();
    Ok(RelocationFacts {
        code_sites: (!sites.is_empty()).then_some(sites),
        data_pointers,
    })
}

/// The page a zero-fill check of [`push_held`] steps by.
const ZERO_CHECK_PAGE: u64 = 0x1000;

/// `bytes`, held at `at` of a section starting at `start`, as segments:
/// only the pages (of the RVA space) that hold a byte other than zero, each
/// run of them one segment, borrowed where `bytes` is (task ARCH-AUDIT-3d).
///
/// A page of zeros is zero fill to every scanner — a word scan of zero fill
/// finds nothing, which is why [`SectionBytes`] does not store it — whether
/// the source stores it (a file's raw data, a memory that lends a region of
/// zeros, a dump's captured page of zeros) or not. The memory door kept no
/// all-zero page before this task (it read page by page and dropped each);
/// a source that lends a section's mapped extent whole — `ImageMemory`
/// lends its zero fill, `OwnedMemory` the zero pages `map_into` mapped —
/// would otherwise make the scans walk every byte of an extent the headers
/// may declare at a gigabyte (the `pe_image` fuzz target's
/// `size-of-image-1gib-section-claims-the-image`).
///
/// Each page checked is one tick of `runs`, the caller's stride (task
/// CANCEL-COLD-GAPS): a memory lends a section's whole region as one chunk,
/// and the check touches every page of it — on a dump mapped for the first
/// time each touch is a page fault, which held the probe unasked for 110 to
/// 170 ms over a Chromium image. `Err` once the call is cancelled; the
/// segments built so far are then dropped on the returning thread, as at
/// the caller's own per-chunk ask — cheap while every memory lends its
/// bytes (a borrowed chunk), a copy freed inline if a source ever hands an
/// owned one (fix round 1, M2).
fn push_held<'a>(
    segments: &mut Vec<(usize, Segment<'a>)>,
    start: u64,
    at: u64,
    bytes: Cow<'a, [u8]>,
    runs: &mut cancel::Stride<'_, '_>,
) -> Result<(), cancel::Cancelled> {
    let end = at + bytes.len() as u64;
    // `[from, to)` of `bytes` as a segment.
    let push = |segments: &mut Vec<(usize, Segment<'a>)>, from: u64, to: u64| {
        let (i, j) = ((from - at) as usize, (to - at) as usize);
        let piece = match &bytes {
            Cow::Borrowed(all) => Cow::Borrowed(&all[i..j]),
            Cow::Owned(all) => Cow::Owned(all[i..j].to_vec()),
        };
        segments.push(((from - start) as usize, Segment::Cow(piece)));
    };
    // The start of the run being kept.
    let mut open: Option<u64> = None;
    let mut page = at;
    while page < end {
        if runs.tick() {
            return Err(cancel::Cancelled);
        }
        let next = (page / ZERO_CHECK_PAGE + 1)
            .saturating_mul(ZERO_CHECK_PAGE)
            .min(end);
        let zero = bytes[(page - at) as usize..(next - at) as usize]
            .iter()
            .all(|&b| b == 0);
        if zero {
            if let Some(from) = open.take() {
                push(segments, from, page);
            }
        } else if open.is_none() {
            open = Some(page);
        }
        page = next;
    }
    if let Some(from) = open {
        push(segments, from, end);
    }
    Ok(())
}

/// `(rva, end)` of each range of `missing`, sorted and joined.
fn holes_of(missing: &[(String, u32, u32)]) -> Vec<(u32, u32)> {
    let mut ranges: Vec<(u32, u32)> = missing
        .iter()
        .map(|&(_, rva, len)| (rva, rva.saturating_add(len)))
        .collect();
    ranges.sort_unstable();
    let mut holes: Vec<(u32, u32)> = Vec::new();
    for (from, to) in ranges {
        match holes.last_mut() {
            Some(last) if from <= last.1 => last.1 = last.1.max(to),
            _ => holes.push((from, to)),
        }
    }
    holes
}

impl<'a> Module<'a> {
    pub fn from_image(image: &'a PeImage, options: &RecoverOptions) -> Result<Self, PeRttiError> {
        Self::from_parsed(&ParsedImage::new(image), options)
    }

    /// [`Module::from_image`] asking `checkpoint` between its reads.
    pub(crate) fn from_image_under(
        image: &'a PeImage,
        options: &RecoverOptions,
        checkpoint: &Checkpoint<'_>,
    ) -> Result<Self, PeRttiError> {
        Self::from_parsed_under(&ParsedImage::new(image), options, checkpoint)
    }

    /// [`Module::from_image`] with the exception, export and import
    /// directories taken from `parsed` — read once per context, or handed in
    /// by the caller (task R1) — rather than read again here.
    pub fn from_parsed(
        parsed: &ParsedImage<'a>,
        options: &RecoverOptions,
    ) -> Result<Self, PeRttiError> {
        Self::from_parsed_under(parsed, options, &Checkpoint::never())
    }

    /// [`Module::from_parsed`] asking `checkpoint` between its reads — the
    /// file door of [`Module::from_source`].
    pub(crate) fn from_parsed_under(
        parsed: &ParsedImage<'a>,
        options: &RecoverOptions,
        checkpoint: &Checkpoint<'_>,
    ) -> Result<Self, PeRttiError> {
        let image: &'a PeImage = parsed.image();
        Self::from_source(image, &FileReads(parsed), options, checkpoint)
    }

    /// The module mapped at `base` in `memory` — the memory door of
    /// [`Module::from_source`], over `module`, the caller's
    /// [`MappedModule`] (its headers read once; the module borrows what the
    /// memory lends).
    pub(crate) fn from_mapped(
        module: &'a MappedModule<'a>,
        memory: &'a dyn MemoryTrait,
        options: &RecoverOptions,
        checkpoint: &Checkpoint<'_>,
    ) -> Result<Self, PeRttiError> {
        Self::from_source(module, &MemoryReads { memory, module }, options, checkpoint)
    }

    /// The one body (task ARCH-AUDIT-3d): the module `source` holds, with
    /// the directories `door` reads.
    ///
    /// * The section table, the machine, the width and the facts are the
    ///   source's; each section is its loader extent
    ///   ([`ModuleSection::mapped_size`]), read chunk by chunk: held bytes
    ///   are segments (borrowed where the source lends them), zero fill is
    ///   not stored, and a range the source does not hold is
    ///   [`Module::missing`] — named, never zeros a scanner reads as words.
    /// * The Guard CF table ([`crate::pe_load_config::guard_table_of`]), the
    ///   base relocations (`pe_relocations`' walk, once the directory is all
    ///   held) and the Rich header are read through the source; a fact it
    ///   could not read is a sentence in [`Module::facts_refused`].
    ///
    /// Asks `checkpoint` per chunk of a section (every
    /// [`cancel::PER_ITEM`]), between the directory reads, and inside the
    /// Guard CF set and the relocation facts. Once cancelled the module is
    /// not built and the caller refuses.
    pub(crate) fn from_source<S: ModuleSource + ?Sized, D: DoorReads>(
        source: &'a S,
        door: &D,
        options: &RecoverOptions,
        checkpoint: &Checkpoint<'_>,
    ) -> Result<Self, PeRttiError> {
        let headers = |error: anyhow::Error| PeRttiError::Headers {
            reason: format!("{error:#}"),
        };
        let machine = source.machine().map_err(headers)?;
        if machine != MACHINE_AMD64 && machine != MACHINE_I386 {
            return Err(PeRttiError::UnsupportedMachine { machine });
        }
        let is_64 = source.is_pe32_plus();
        let listed = source.sections().map_err(headers)?;
        let len = source.byte_len();
        let mut sections = Vec::new();
        let mut missing = Vec::new();
        // Asked per chunk (task K3h): a relocated image's runs are split at
        // every patched word, millions on a Chromium image mapped at its
        // dump's base, which held the probe unasked for 190 ms here.
        let mut runs = checkpoint.stride(cancel::PER_ITEM);
        for section in listed.iter() {
            let start = u64::from(section.rva).min(len);
            let end = start
                .saturating_add(u64::from(section.mapped_size))
                .min(len);
            let mut segments = Vec::new();
            let mut at = start;
            while at < end {
                if runs.tick() {
                    return Err(cancel::Cancelled.into());
                }
                // Zero fill the source knows of is stepped over unread.
                if let Some(zero_end) = source.zero_fill_end(at).filter(|&z| z > at) {
                    at = zero_end.min(end);
                    continue;
                }
                let Some(chunk) = Chunks::new(source, at, end - at).next() else {
                    break;
                };
                let n = chunk.len();
                match chunk {
                    Chunk::Held(bytes) => {
                        push_held(&mut segments, start, at, bytes, &mut runs)?;
                    }
                    Chunk::Zero(_) | Chunk::Unmapped(_) | Chunk::Truncated(_) => {}
                    // `Absent`, and any state a later source measures.
                    _ => note_missing(&mut missing, &section.name, at as u32, n as u32),
                }
                at += n;
            }
            let is_code = section.characteristics & SCN_EXECUTE != 0;
            sections.push(SectionView {
                name: section.name.clone(),
                rva: section.rva,
                bytes: SectionBytes::new((end - start) as usize, segments),
                is_code,
                initialised: section.characteristics & SCN_UNINITIALIZED == 0
                    && section.raw_size != 0,
                scanned: should_scan(section.characteristics, section.raw_size, options),
                writable: section.characteristics & SCN_WRITE != 0,
            });
        }
        checkpoint.check()?;
        let (functions, functions_refused) = if is_64 {
            match door.functions() {
                Ok(functions) => (functions, None),
                Err(reason) => (Vec::new(), Some(reason)),
            }
        } else {
            (Vec::new(), None)
        };
        checkpoint.check()?;
        let mut facts_refused = Vec::new();
        let exports = match directory_not_held(
            source,
            DIRECTORY_EXPORT,
            Some(EXPORT_DIRECTORY_SIZE),
            "the export directory",
        )
        .map_or_else(|| door.exports(), Err)
        {
            Ok(exports) => exports,
            Err(reason) => {
                facts_refused.push(format!(
                    "the export directory was not read, so no export is a function start or a vtable's symbol: {reason}"
                ));
                HashMap::new()
            }
        };
        checkpoint.check()?;
        let guard_fids = match guard_fids_of(source, checkpoint)? {
            Ok(fids) => fids,
            Err(reason) => {
                facts_refused.push(format!(
                    "the Guard CF function table was not read, so a slot run is not held to the image's address-taken functions: {reason}"
                ));
                None
            }
        };
        let rich_verified = match rich_verified_of(source) {
            Ok(verified) => verified,
            Err(reason) => {
                facts_refused.push(format!(
                    "the Rich header's window (to e_lfanew) was not read, so the headers are not taken as the Microsoft linker's: {reason}"
                ));
                false
            }
        };
        let mut module = Module {
            base: source.base(),
            is_64,
            size_of_image: source.size_of_image(),
            sections,
            functions,
            functions_refused,
            exports,
            imports: Vec::new(),
            imports_refused: None,
            imports_unnamed: Vec::new(),
            holes: holes_of(&missing),
            missing,
            facts_refused,
            source: door.source(),
            rich_verified,
            guard_fids,
            code_relocations: None,
            data_pointers: Vec::new(),
        };
        if !options.skip_code_scan {
            let relocations = match source.directory(DIRECTORY_BASERELOC) {
                Ok(Some(_)) => directory_not_held(
                    source,
                    DIRECTORY_BASERELOC,
                    None,
                    "the base relocation directory",
                )
                .map_or_else(|| door.relocation_blocks(), Err),
                Ok(None) => Ok(Vec::new()),
                Err(error) => Err(format!("{error:#}")),
            };
            match relocations {
                Ok(blocks) => {
                    let facts = relocation_facts_of(source, &module, &listed, &blocks, checkpoint)?;
                    module.code_relocations = facts.code_sites;
                    module.data_pointers = facts.data_pointers;
                }
                Err(reason) => module.facts_refused.push(format!(
                    "the base relocations were not read, so the code scan takes an absolute operand anywhere rather than only at a relocated site, and no relocated word names an object: {reason}"
                )),
            }
        }
        module.functions.sort_by_key(|f| f.begin);
        checkpoint.check()?;
        let width = module.width();
        let value_at = |va: u64| {
            let rva = u32::try_from(va.checked_sub(source.base())?).ok()?;
            let mut word = [0u8; 8];
            read_rva(source, rva, &mut word[..width]).ok()?;
            Some(u64::from_le_bytes(word))
        };
        let (imports, refused, unnamed) = match directory_not_held(
            source,
            DIRECTORY_IMPORT,
            Some(IMPORT_DESCRIPTOR_SIZE),
            "the import directory",
        ) {
            Some(reason) => import_slots(module.base, Err(reason), value_at),
            None => door.with_imports(|listed| import_slots(module.base, listed, value_at)),
        };
        module.imports = imports;
        module.imports_refused = refused;
        module.imports_unnamed = unnamed;
        Ok(module)
    }

    /// Whether the `len` bytes at `va` are all held: none lies in a range
    /// the source does not hold ([`Module::missing`]). A range outside the
    /// image is the reader's own bound to check.
    pub fn held(&self, va: u64, len: u64) -> bool {
        self.hole_end(va, len).is_none()
    }

    /// The VA where the first range the source does not hold among the
    /// `len` bytes at `va` ends, or `None` when they are all held — for a
    /// scan that steps over the range in one move.
    pub fn hole_end(&self, va: u64, len: u64) -> Option<u64> {
        let rva = va.checked_sub(self.base)?;
        let end = rva.saturating_add(len);
        let i = self
            .holes
            .partition_point(|&(_, hole_end)| u64::from(hole_end) <= rva);
        let &(from, to) = self.holes.get(i)?;
        (u64::from(from) < end).then(|| self.base.saturating_add(u64::from(to)))
    }

    /// 8 or 4.
    pub fn width(&self) -> usize {
        if self.is_64 { 8 } else { 4 }
    }

    pub fn contains_va(&self, va: u64) -> bool {
        va >= self.base && va - self.base < u64::from(self.size_of_image)
    }

    pub fn rva_of(&self, va: u64) -> Option<u32> {
        if self.contains_va(va) {
            u32::try_from(va - self.base).ok()
        } else {
            None
        }
    }

    pub fn section_of_rva(&self, rva: u32) -> Option<&SectionView<'a>> {
        self.sections
            .iter()
            .find(|s| rva >= s.rva && rva < s.end_rva())
    }

    pub fn section_of(&self, va: u64) -> Option<&SectionView<'a>> {
        self.section_of_rva(self.rva_of(va)?)
    }

    pub fn is_code_rva(&self, rva: u32) -> bool {
        self.section_of_rva(rva).is_some_and(|s| s.is_code)
    }

    /// `len` bytes at `va`, inside one section: borrowed from the bytes
    /// held when one segment holds them all, assembled otherwise (task
    /// FUZZ-F1). Every caller bounds `len`: a structure, an instruction
    /// window, or a table under its ceiling.
    pub fn bytes_at(&self, va: u64, len: usize) -> Option<Cow<'_, [u8]>> {
        let rva = self.rva_of(va)?;
        let section = self.section_of_rva(rva)?;
        let start = (rva - section.rva) as usize;
        section.bytes.get(start..start.checked_add(len)?)
    }

    pub fn read_u32(&self, va: u64) -> Option<u32> {
        self.bytes_at(va, 4)
            .map(|b| u32::from_le_bytes(b[..].try_into().unwrap()))
    }

    pub fn read_i32(&self, va: u64) -> Option<i32> {
        self.read_u32(va).map(|v| v as i32)
    }

    pub fn read_u64(&self, va: u64) -> Option<u64> {
        self.bytes_at(va, 8)
            .map(|b| u64::from_le_bytes(b[..].try_into().unwrap()))
    }

    /// A pointer-sized word.
    pub fn read_ptr(&self, va: u64) -> Option<u64> {
        if self.is_64 {
            self.read_u64(va)
        } else {
            self.read_u32(va).map(u64::from)
        }
    }

    /// A pointer-sized word read as a signed integer.
    pub fn read_iptr(&self, va: u64) -> Option<i64> {
        if self.is_64 {
            self.read_u64(va).map(|v| v as i64)
        } else {
            self.read_u32(va).map(|v| i64::from(v as i32))
        }
    }

    /// An RTTI pointer field: an RVA on x64, an absolute VA on x86 — as a
    /// VA at the mapped base either way.
    pub fn rtti_pointer(&self, va: u64) -> Option<u64> {
        let raw = self.read_u32(va)?;
        Some(if self.is_64 {
            self.base + u64::from(raw)
        } else {
            u64::from(raw)
        })
    }

    /// The value an RTTI pointer field holds for the object at `target`:
    /// its RVA on x64, its VA on x86 (a moved image's absolute pointers were
    /// relocated by the loader, which refuses a moved image it cannot
    /// relocate — so a pointer read is always at the mapped base).
    pub fn rtti_pointer_value(&self, target: u64) -> Option<u32> {
        if self.is_64 {
            self.rva_of(target)
        } else {
            u32::try_from(target).ok()
        }
    }

    /// A NUL-terminated ASCII string at `va`, at most
    /// [`MAX_RTTI_NAME_LENGTH`] bytes, inside one section.
    pub fn read_name(&self, va: u64) -> Result<String, NameError> {
        let rva = self.rva_of(va).ok_or(NameError::OutsideImage)?;
        let section = self.section_of_rva(rva).ok_or(NameError::OutsideImage)?;
        let start = (rva - section.rva) as usize;
        let stop = start
            .saturating_add(MAX_RTTI_NAME_LENGTH + 1)
            .min(section.bytes.len());
        let window = section
            .bytes
            .get(start..stop.max(start))
            .ok_or(NameError::OutsideImage)?;
        let end = memchr::memchr(0, &window).ok_or(NameError::Unterminated {
            cap: MAX_RTTI_NAME_LENGTH,
        })?;
        let name = &window[..end];
        if !name.iter().all(|b| b.is_ascii_graphic()) {
            return Err(NameError::NotAscii);
        }
        Ok(String::from_utf8_lossy(name).into_owned())
    }

    /// What a slot's value is (seat 1, item 40). `memory` is the guest
    /// memory a dump's module came from, for the one question the bytes
    /// cannot answer: whether a word outside this module points at
    /// something the memory holds (another module, the heap —
    /// [`SlotKind::Foreign`]: a hooked slot, a rewritten import thunk) or is
    /// just a number (a file, or an address the dump does not map).
    pub fn slot_kind(&self, value: u64, memory: Option<&dyn MemoryTrait>) -> SlotKind {
        let Some(rva) = self.rva_of(value) else {
            // Presence, not lending: a backing may hold the byte and lend
            // nothing (a windowed piece, fix round 2 of task ARCH-AUDIT-2a1).
            let mapped = memory.is_some_and(|memory| memory.is_mapped(value));
            return if mapped {
                SlotKind::Foreign
            } else {
                SlotKind::NotCode
            };
        };
        if !self.is_code_rva(rva) {
            return SlotKind::NotCode;
        }
        if !self.is_64 || self.functions.is_empty() {
            return SlotKind::Code;
        }
        match lookup_runtime_function(&self.functions, rva) {
            Some(function) if function.begin == rva => SlotKind::FunctionEntry,
            Some(_) => SlotKind::MidFunction,
            None => SlotKind::Code,
        }
    }

    /// Whether `value` is a code address of this image.
    pub fn is_code_va(&self, value: u64) -> bool {
        self.rva_of(value).is_some_and(|rva| self.is_code_rva(rva))
    }

    /// The slot walk every ABI shares: from `start` (the address point)
    /// while each word is code (or `accept` says the word is a slot of
    /// another kind), stopping at a recognised header, a word code names
    /// as data (`referenced`: the next object, task P2), a non-code word, a
    /// foreign pointer, the section end or the ceiling.
    pub fn walk_slots(
        &self,
        start: u64,
        stops: Stops<'_>,
        accept: &dyn Fn(u64, u64) -> Option<SlotKind>,
        symbols: Option<&dyn SymbolLookup>,
        memory: Option<&dyn MemoryTrait>,
        budget: &SlotBudget,
    ) -> (Vec<Slot>, VTableEnd) {
        let width = self.width() as u64;
        let Some(section) = self.section_of(start) else {
            return (Vec::new(), VTableEnd::SectionEnd);
        };
        let end = self.base + u64::from(section.end_rva());
        let mut slots = Vec::new();
        let mut at = start;
        loop {
            if at + width > end {
                return (slots, VTableEnd::SectionEnd);
            }
            if at != start && stops.headers.contains(&at) {
                return (slots, VTableEnd::NextHeader { at });
            }
            if at != start && stops.referenced.contains(&at) {
                return (slots, VTableEnd::Referenced { at });
            }
            // A word the source does not hold is no word to judge the run
            // by (task ARCH-AUDIT-3d): the zeros it reads as were never the
            // module's.
            if !self.held(at, width) {
                return (slots, VTableEnd::NotRead { at });
            }
            let Some(value) = self.read_ptr(at) else {
                return (slots, VTableEnd::SectionEnd);
            };
            let kind = match accept(at, value) {
                Some(kind) => kind,
                None => match self.slot_kind(value, memory) {
                    SlotKind::NotCode => return (slots, VTableEnd::NotCode { at, value }),
                    // A pointer into **another module** that this memory
                    // holds: in a dump that is either a hooked slot in the
                    // middle of a vtable or the first entry of the next
                    // table (an IAT, a delay-load thunk array). The two are
                    // told apart by one word of lookahead — a hooked slot
                    // has the class's own code after it, a following table
                    // does not — so that `SlotKind::Foreign` reaches the
                    // consumer, which is the difference between "this slot
                    // was hooked" and "this vtable ends here" and the whole
                    // reason a dump is being read (review M4, critique item
                    // 44). A run may not *begin* with one.
                    SlotKind::Foreign
                        if !slots.is_empty()
                            && self
                                .read_ptr(at + width)
                                .is_some_and(|next| self.is_code_va(next)) =>
                    {
                        SlotKind::Foreign
                    }
                    SlotKind::Foreign => return (slots, VTableEnd::Foreign { at, value }),
                    kind => kind,
                },
            };
            // Review I3: on an image that lists its address-taken
            // functions, a code word it does not list is not a method.
            if let Some(fids) = &self.guard_fids
                && matches!(
                    kind,
                    SlotKind::Code | SlotKind::FunctionEntry | SlotKind::MidFunction
                )
                && !self.rva_of(value).is_some_and(|rva| fids.contains(&rva))
            {
                return (slots, VTableEnd::NotAddressTaken { at, value });
            }
            let symbol = symbols.and_then(|s| s.symbol_at(value));
            let kind = match &symbol {
                Some(name)
                    if crate::demangle::msvc_symbols::is_thunk_symbol(name)
                        || crate::demangle::itanium_symbols::is_thunk_symbol(name) =>
                {
                    SlotKind::Thunk
                }
                _ => kind,
            };
            if !budget.spend() {
                return (
                    slots,
                    VTableEnd::ImageBudget {
                        slots: MAX_RTTI_SLOTS_PER_IMAGE,
                    },
                );
            }
            slots.push(Slot {
                va: value,
                kind,
                symbol,
            });
            if slots.len() >= MAX_VTABLE_SLOTS {
                return (
                    slots,
                    VTableEnd::Ceiling {
                        slots: MAX_VTABLE_SLOTS,
                    },
                );
            }
            at += width;
        }
    }
}

/// Why a name could not be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NameError {
    OutsideImage,
    Unterminated { cap: usize },
    NotAscii,
}

impl std::fmt::Display for NameError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            NameError::OutsideImage => f.write_str("the name lies outside the image's sections"),
            NameError::Unterminated { cap } => {
                write!(
                    f,
                    "the name is not NUL-terminated within MAX_RTTI_NAME_LENGTH ({cap})"
                )
            }
            NameError::NotAscii => f.write_str("the name holds bytes that are not printable ASCII"),
        }
    }
}

/// Readable, initialised, not discardable, not code (unless asked).
fn should_scan(characteristics: u32, raw_size: u32, options: &RecoverOptions) -> bool {
    let readable = characteristics & SCN_READ != 0;
    let initialised = characteristics & SCN_UNINITIALIZED == 0 && raw_size != 0;
    let discardable = characteristics & SCN_DISCARDABLE != 0;
    let code = characteristics & SCN_EXECUTE != 0;
    readable && initialised && !discardable && (!code || options.scan_code_sections)
}

/// The named imports with their IAT slots and what each slot holds, from
/// [`crate::pe_imports::read_pe_imports`] — the crate's one import reader,
/// with its ceilings (`MAX_IMPORT_DESCRIPTORS`, `MAX_IAT_SLOTS` counted
/// over every slot, ordinal ones included) and its named refusals. Until
/// wave 6 task 11 fix round 1 (I4) type recovery walked the directory
/// itself: ordinal slots uncounted, the chain cut silently at 4,096
/// descriptors. Ordinal imports are listed by the reader and skipped here
/// (they have no name to match a `__cxxabiv1` vtable by). A refusal is
/// returned as its sentence, for the scan summary.
fn import_slots(
    base: u64,
    listed: Result<
        (
            &[crate::pe_imports::PeImport],
            &[crate::pe_imports::ImportNote],
        ),
        String,
    >,
    value_at: impl Fn(u64) -> Option<u64>,
) -> (Vec<ImportSlot>, Option<String>, Vec<ImportNote>) {
    let (list, notes) = match listed {
        Ok(listed) => listed,
        Err(error) => return (Vec::new(), Some(error), Vec::new()),
    };
    let unnamed = notes.to_vec();
    let mut out = Vec::new();
    for import in list {
        let crate::pe_imports::ImportName::Named(name) = &import.name else {
            continue;
        };
        let Some(slot_va) = base.checked_add(u64::from(import.iat_rva)) else {
            continue;
        };
        out.push(ImportSlot {
            library: import.library.clone(),
            name: name.clone(),
            slot_va,
            value: value_at(slot_va).unwrap_or(0),
        });
    }
    (out, None, unnamed)
}

// ===========================================================================
// Scanning helpers
// ===========================================================================

impl Module<'_> {
    /// A cancelled call's module: the section bytes it copied out of guest
    /// memory go to the checkpoint's graveyard (task R8: a third of a
    /// gigabyte for `msedge.dll`, 11 ms to free).
    pub(crate) fn bury(self, checkpoint: &Checkpoint<'_>) {
        bury_sections(checkpoint, self.sections);
    }

    /// A finished call's module: the same bytes, freed on the reaper rather
    /// than between two asks of the probe
    /// ([`Checkpoint::release`](crate::cancel::Checkpoint)). Task K2 stage
    /// GREEN part 2: the tail of one module's recovery was the census's
    /// largest stretch, and freeing the copies is part of it.
    pub(crate) fn release(self, checkpoint: &Checkpoint<'_>) {
        let mut buried: Buried = (Vec::new(), Vec::new());
        for section in self.sections {
            section.bytes.into_owned_segments(&mut buried);
        }
        checkpoint.release(buried);
    }
}

/// The bytes a cancelled read of a module had copied, handed to the
/// checkpoint's graveyard (task R8).
fn bury_sections(checkpoint: &Checkpoint<'_>, sections: Vec<SectionView<'_>>) {
    let mut buried: Buried = (Vec::new(), Vec::new());
    for section in sections {
        section.bytes.into_owned_segments(&mut buried);
    }
    checkpoint.bury(buried);
}

/// Every aligned `width`-byte word of `bytes` that is not zero fill far from
/// anything held, as `(offset, value)` in order — until `checkpoint` says
/// the call is cancelled: it is asked once every [`WORDS_PER_ASK`] words,
/// and a cancelled scan ends early (the caller's phase boundary then
/// refuses the call; task R8).
///
/// **The same answer as every word of the flat extent** (task FUZZ-F1),
/// for every scan here: a word it leaves out is zero and has
/// [`HALO_WORDS`] zero words on either side of it, and every scanner looks
/// for non-zero values, or — the Rust header, the VTT runs — for a pattern
/// of at most three consecutive words that a run of zero words ends.
pub(crate) fn words<'b>(
    bytes: &'b SectionBytes<'_>,
    width: usize,
    checkpoint: &'b Checkpoint<'_>,
) -> impl Iterator<Item = (usize, u64)> + 'b {
    Words {
        bytes,
        width,
        checkpoint,
        spans: bytes.word_spans(width).spans.into_iter(),
        at: 0,
        end: 0,
        fast: &[],
        fast_at: 0,
        index: 0,
        stopped: false,
    }
}

/// The iterator behind [`words`]: a span at a time, the words inside one
/// segment read from its slice, the few at its edges and in its halo read
/// through [`SectionBytes::read`].
struct Words<'b, 'c, 'p> {
    bytes: &'b SectionBytes<'c>,
    width: usize,
    checkpoint: &'b Checkpoint<'p>,
    spans: std::vec::IntoIter<Range<usize>>,
    at: usize,
    end: usize,
    /// The segment the last word came from, and its offset.
    fast: &'b [u8],
    fast_at: usize,
    index: usize,
    stopped: bool,
}

impl Iterator for Words<'_, '_, '_> {
    type Item = (usize, u64);

    fn next(&mut self) -> Option<(usize, u64)> {
        if self.stopped {
            return None;
        }
        while self.at >= self.end {
            let span = self.spans.next()?;
            self.at = span.start;
            self.end = span.end;
        }
        if self.index.is_multiple_of(WORDS_PER_ASK) && self.index != 0 && self.checkpoint.poll() {
            self.stopped = true;
            return None;
        }
        let (at, width) = (self.at, self.width);
        let inside =
            |fast: &[u8], fast_at: usize| at >= fast_at && at + width <= fast_at + fast.len();
        if !inside(self.fast, self.fast_at)
            && let Some((start, bytes)) = self.bytes.segment_at(at)
        {
            self.fast = bytes;
            self.fast_at = start;
        }
        let value = if inside(self.fast, self.fast_at) {
            let chunk = &self.fast[at - self.fast_at..at - self.fast_at + width];
            if width == 8 {
                u64::from_le_bytes(chunk.try_into().unwrap())
            } else {
                u64::from(u32::from_le_bytes(chunk.try_into().unwrap()))
            }
        } else {
            self.bytes.word(at, width)
        };
        self.index += 1;
        self.at += width;
        Some((at, value))
    }
}

/// How many words a scan reads between two asks of its checkpoint: a word
/// is a load and a compare or a hash lookup, a few nanoseconds, so 16,384
/// of them are well under a tenth of a millisecond (task R8).
pub(crate) const WORDS_PER_ASK: usize = 16 * 1024;

/// How many bytes a `memmem` search covers between two asks of its
/// checkpoint: 16 MiB, about 2 ms of search (task R8: `msedge.dll`'s code
/// section is 250 MB, 25 ms of search in one piece).
const BYTES_PER_SEARCH: usize = 16 << 20;

/// Every offset of `finder`'s needle in `bytes` — in order, each once — the
/// search made in [`BYTES_PER_SEARCH`] pieces with the checkpoint asked
/// between them (and between segments); a cancelled search ends early.
///
/// **The same matches as the flat extent's** (task FUZZ-F1): each segment
/// is searched, and a match that crosses a segment's edge — into zero fill,
/// the needle ending (or beginning) in zero bytes, or into a touching
/// segment — is found in a window of the needle's length on either side of
/// the edge. A needle of zero bytes only would match in zero fill, which no
/// scanner searches for.
pub(crate) fn find_all<'b>(
    finder: &'b memchr::memmem::Finder<'_>,
    bytes: &'b SectionBytes<'_>,
    checkpoint: &'b Checkpoint<'_>,
) -> impl Iterator<Item = usize> + 'b {
    let needle = finder.needle();
    debug_assert!(needle.iter().any(|&b| b != 0), "a needle of zeros");
    let n = needle.len();
    let leads_with_zero = needle.first() == Some(&0);
    // The matches in `range` that `keep` keeps, from a copy of the range.
    let window = move |range: Range<usize>, keep: &dyn Fn(usize) -> bool| -> Vec<usize> {
        let range = range.start..range.end.min(bytes.len());
        let Some(copy) = bytes.get(range.clone()) else {
            return Vec::new();
        };
        finder
            .find_iter(&copy)
            .map(|at| range.start + at)
            .filter(|&at| keep(at))
            .collect()
    };
    let mut last: Option<usize> = None;
    bytes
        .segments()
        .iter()
        .enumerate()
        .map_while(move |(index, segment)| (index == 0 || !checkpoint.poll()).then_some(segment))
        .flat_map(move |(start, segment)| {
            let (start, end) = (*start, start + segment.len());
            let leading = if leads_with_zero && n > 1 {
                window(start.saturating_sub(n - 1)..start + n - 1, &|at| {
                    at < start && at + n > start
                })
            } else {
                Vec::new()
            };
            let trailing = if n > 1 {
                window(end.saturating_sub(n - 1)..end + n - 1, &|at| {
                    at < end && at + n > end
                })
            } else {
                Vec::new()
            };
            leading
                .into_iter()
                .chain(find_in(finder, segment, checkpoint).map(move |at| start + at))
                .chain(trailing)
        })
        .filter(move |&at| {
            if last.is_some_and(|last| at <= last) {
                return false;
            }
            last = Some(at);
            true
        })
}

/// [`find_all`] over one slice.
fn find_in<'b>(
    finder: &'b memchr::memmem::Finder<'_>,
    bytes: &'b [u8],
    checkpoint: &'b Checkpoint<'_>,
) -> impl Iterator<Item = usize> + 'b {
    let overlap = finder.needle().len().saturating_sub(1);
    (0..bytes.len().div_ceil(BYTES_PER_SEARCH))
        .map_while(move |piece| {
            if piece != 0 && checkpoint.poll() {
                return None;
            }
            let start = piece * BYTES_PER_SEARCH;
            let end = (start + BYTES_PER_SEARCH).min(bytes.len());
            // A match that starts in this piece may end in the next one.
            let window = &bytes[start..(end + overlap).min(bytes.len())];
            Some(
                finder
                    .find_iter(window)
                    .map(move |at| start + at)
                    .filter(move |&at| at < end),
            )
        })
        .flatten()
}

/// Which sections a scan reads.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Scope {
    /// The data sections ([`SectionView::scanned`]): readable, initialised,
    /// not discardable, not code — where a *shape* is looked for (a Rust
    /// header, an Itanium typeinfo), because code bytes look like anything.
    Data,
    /// Those and the executable sections too — for a scan whose hits are
    /// **structurally validated** (a 4-byte reference to a known descriptor
    /// that must then pass the locator self-check and name a hierarchy
    /// descriptor): what finds the RTTI of an x86 System32 DLL, which is
    /// linked `/MERGE:.rdata=.text` and has no data section for its
    /// locators and vftables at all (measured on `msvcp140.dll`,
    /// `combase.dll`, `d3d11.dll` from `SysWOW64`; seat 1, item 42).
    DataAndCode,
}

/// Run `f` over every section in `scope` — under `parallel`, on rayon's
/// pool — and concatenate the results in section order (the caller sorts
/// by VA; the concatenation order is the same either way).
pub(crate) fn over_sections<'a, T: Send>(
    module: &'a Module<'a>,
    scope: Scope,
    f: impl Fn(&'a SectionView<'a>) -> Vec<T> + Sync + Send,
) -> Vec<T> {
    let scanned: Vec<&SectionView<'_>> = module
        .sections
        .iter()
        .filter(|s| s.scanned || (scope == Scope::DataAndCode && s.is_code && s.initialised))
        .collect();
    #[cfg(feature = "parallel")]
    {
        use rayon::prelude::*;
        scanned
            .par_iter()
            .map(|s| f(s))
            .collect::<Vec<_>>()
            .into_iter()
            .flatten()
            .collect()
    }
    #[cfg(not(feature = "parallel"))]
    {
        scanned.iter().flat_map(|s| f(s)).collect()
    }
}

// ===========================================================================
// Diagnostics with a per-code cap
// ===========================================================================

/// The diagnostics sink: at most [`MAX_RTTI_DIAGNOSTICS_PER_CODE`] entries
/// per `(code, subject-kind)`, then one `…and N more` line with the exact
/// count.
pub(crate) struct Sink {
    entries: Vec<Refusal>,
    counts: BTreeMap<(&'static str, String), usize>,
}

impl Sink {
    pub fn new() -> Self {
        Sink {
            entries: Vec::new(),
            counts: BTreeMap::new(),
        }
    }

    /// Push under `code`, counted under `bucket` (a short kind name so the
    /// cap is per kind of finding, not per code).
    pub fn push(
        &mut self,
        severity: Severity,
        code: &'static str,
        bucket: &str,
        subject: String,
        message: String,
    ) {
        let count = self.counts.entry((code, bucket.to_string())).or_insert(0);
        *count += 1;
        if *count <= MAX_RTTI_DIAGNOSTICS_PER_CODE {
            self.entries
                .push(Refusal::new(severity, subject, message, code));
        }
    }

    /// [`push`](Self::push) with the subject and message built only when the
    /// entry is kept: past the cap a finding is counted, not formatted — a
    /// hostile table can have a million of them (task R13).
    pub fn push_with(
        &mut self,
        severity: Severity,
        code: &'static str,
        bucket: &str,
        entry: impl FnOnce() -> (String, String),
    ) {
        let count = self.counts.entry((code, bucket.to_string())).or_insert(0);
        *count += 1;
        if *count <= MAX_RTTI_DIAGNOSTICS_PER_CODE {
            let (subject, message) = entry();
            self.entries
                .push(Refusal::new(severity, subject, message, code));
        }
    }

    pub fn note(
        &mut self,
        code: &'static str,
        bucket: &str,
        subject: impl Into<String>,
        message: impl Into<String>,
    ) {
        self.push(Severity::Note, code, bucket, subject.into(), message.into());
    }

    pub fn degraded(
        &mut self,
        code: &'static str,
        bucket: &str,
        subject: impl Into<String>,
        message: impl Into<String>,
    ) {
        self.push(
            Severity::Degraded,
            code,
            bucket,
            subject.into(),
            message.into(),
        );
    }

    pub fn finish(mut self) -> Diagnostics {
        let mut diagnostics = Diagnostics::new();
        let overflow: Vec<(&'static str, String, usize)> = self
            .counts
            .iter()
            .filter(|(_, n)| **n > MAX_RTTI_DIAGNOSTICS_PER_CODE)
            .map(|((code, bucket), n)| (*code, bucket.clone(), *n))
            .collect();
        for (code, bucket, n) in overflow {
            let severity = self
                .entries
                .iter()
                .find(|e| e.code == code)
                .map(|e| e.severity)
                .unwrap_or(Severity::Note);
            self.entries.push(Refusal::new(
                severity,
                bucket.clone(),
                format!(
                    "…and {} more {bucket} findings under {code} (of {n}) not listed: MAX_RTTI_DIAGNOSTICS_PER_CODE is {MAX_RTTI_DIAGNOSTICS_PER_CODE}",
                    n - MAX_RTTI_DIAGNOSTICS_PER_CODE
                ),
                code,
            ));
        }
        for entry in self.entries {
            diagnostics.push(entry);
        }
        diagnostics
    }
}

// ===========================================================================
// What a scanner hands back
// ===========================================================================

/// One ABI's findings before ids are assigned — the orchestrator merges,
/// sorts and numbers.
pub(crate) struct Found {
    pub type_descriptors: Vec<TypeDescriptor>,
    pub classes: Vec<Class>,
    pub all_bases: Vec<Vec<super::BaseRef>>,
    pub vtables: Vec<VTable>,
    pub vtts: Vec<Vtt>,
    /// Header-word VAs this ABI recognised (the stop set for every slot
    /// walk): MSVC the COL-pointer word before a vftable; Itanium the
    /// `offset_to_top` word; Rust the header's first word.
    pub headers: HashSet<u64>,
    /// The summary line for `PE0046`.
    pub summary: String,
}

impl Found {
    pub fn empty(summary: String) -> Self {
        Found {
            type_descriptors: Vec::new(),
            classes: Vec::new(),
            all_bases: Vec::new(),
            vtables: Vec::new(),
            vtts: Vec::new(),
            headers: HashSet::new(),
            summary,
        }
    }
}

// ===========================================================================
// The orchestrator
// ===========================================================================

/// The indices `0..n` sorted by `key` (stable, so equal keys keep their
/// discovery order).
fn permutation(n: usize, key: impl Fn(usize) -> u64) -> Vec<usize> {
    let mut order: Vec<usize> = (0..n).collect();
    order.sort_by_key(|&i| key(i));
    order
}

/// `inverse[old] = new` for a permutation `order[new] = old`.
fn inverse(order: &[usize]) -> Vec<usize> {
    let mut inverse = vec![0; order.len()];
    for (new, &old) in order.iter().enumerate() {
        inverse[old] = new;
    }
    inverse
}

pub(crate) fn recover(
    module: &Module<'_>,
    symbols: Option<&dyn SymbolLookup>,
    options: &RecoverOptions,
    memory: Option<&dyn MemoryTrait>,
    checkpoint: &Checkpoint<'_>,
) -> Result<TypeInfo, PeRttiError> {
    let mut sink = Sink::new();
    let scanned: Vec<String> = module
        .sections
        .iter()
        .filter(|s| s.scanned)
        .map(|s| s.name.clone())
        .collect();
    // A sentence per missing page range and per unnamed descriptor, asked
    // every `PER_ITEM` (fix round 2: the Chromium image mapped without its
    // `DllMain` in a full dump has thousands of ranges the dump does not
    // hold, and their sentences were 17 ms of a 47 ms stretch without an
    // ask, 147 ms on a loaded host).
    let mut stride = checkpoint.stride(cancel::PER_ITEM);
    for (section, rva, len) in &module.missing {
        if stride.tick() {
            return Err(PeRttiError::Cancelled);
        }
        sink.degraded(
            diagnostics::RTTI_SCAN_SUMMARY,
            "missing page",
            format!("section {section}"),
            format!(
                "RVA {rva:#x}+{len:#x} of section `{section}` is not in the memory: nothing in it was read, so nothing in it was found, and a slot run that reaches it ends there (VTableEnd::NotRead)"
            ),
        );
    }
    for why in &module.facts_refused {
        sink.degraded(
            diagnostics::RTTI_SCAN_SUMMARY,
            "image facts",
            "type recovery",
            why.clone(),
        );
    }
    for note in &module.imports_unnamed {
        if stride.tick() {
            return Err(PeRttiError::Cancelled);
        }
        let message = format!(
            "no Itanium typeinfo is resolved through the imports this says are not listed: {note}"
        );
        // Every variant by name, no catch-all: a new note is a compile
        // error here, not a `PE0120` (task R38 fix round 1, review M4).
        match note {
            ImportNote::NoNameTable { .. } => sink.degraded(
                diagnostics::IMPORT_DESCRIPTOR_UNNAMED,
                "import directory",
                "import descriptor",
                message,
            ),
            ImportNote::ChainEnded { .. } => sink.degraded(
                diagnostics::IMPORT_CHAIN_ENDED,
                "import directory",
                "import descriptor",
                message,
            ),
            ImportNote::DelayDescriptorSkipped { .. } => sink.degraded(
                diagnostics::DELAY_DESCRIPTOR_SKIPPED,
                "delay-load directory",
                "delay-load descriptor",
                message,
            ),
        }
    }
    if let Some(why) = &module.imports_refused {
        sink.degraded(
            diagnostics::RTTI_SCAN_SUMMARY,
            "import directory",
            "import directory",
            format!(
                "the import directory was refused by read_pe_imports, so no Itanium typeinfo is resolved through an import: {why}"
            ),
        );
    }
    if scanned.is_empty() {
        sink.note(
            diagnostics::ABI_SCANNER_SKIPPED,
            "no sections",
            "type recovery",
            "the image has no readable, initialised, non-code, non-discardable section: nothing was scanned (RecoverOptions::scan_code_sections reads the code sections too)",
        );
    }

    // Phase 1: every ABI discovers its headers and objects.
    let mut founds: Vec<(Abi, Found)> = Vec::new();
    let budget = SlotBudget::new();
    // Asked between the phases here and inside every scanner's loops
    // (task R8); a scanner stopped early answers in part, and the phase
    // boundary after it refuses the call.
    let msvc = super::msvc::scan(module, symbols, &mut sink, checkpoint);
    checkpoint.check()?;
    let itanium = super::itanium::scan(
        module, symbols, options, memory, &budget, &mut sink, checkpoint,
    );
    checkpoint.check()?;
    let rust = super::rust::scan(module, symbols, memory, &budget, &mut sink, checkpoint);
    checkpoint.check()?;
    let mut headers: HashSet<u64> = HashSet::new();
    for found in [&msvc, &itanium, &rust] {
        headers.extend(found.headers.iter().copied());
    }
    // The code's own word on where objects begin (task P2): every address an
    // instruction names as data, and every exported address — a slot run
    // ends at either.
    let code = if options.skip_code_scan {
        super::code_scan::CodeFacts::default()
    } else {
        super::code_scan::scan_code(module, !options.skip_rttiless, checkpoint)?
    };
    let mut referenced = code.referenced.clone();
    referenced.extend(module.exports.values().copied());
    // A relocated data word that points at a word holding a code address
    // outside the code: a static object's vptr, a pointer to the next object.
    let width = module.width() as u64;
    let mut stride = checkpoint.stride(cancel::PER_ITEM);
    for &value in &module.data_pointers {
        if stride.tick() {
            return Err(PeRttiError::Cancelled);
        }
        if value % width == 0
            && !module.is_code_va(value)
            && module.read_ptr(value).is_some_and(|w| module.is_code_va(w))
        {
            referenced.insert(value);
        }
    }
    if !options.skip_code_scan {
        sink.note(
            diagnostics::RTTI_SCAN_SUMMARY,
            "code scan",
            "code sections",
            format!(
                "the code scan decoded {} bytes and found {} data addresses that hold a code address and {} stores of an image address; {} code segment(s) not decoded because another code section maps the same bytes; {} absolute operand(s) name an address of the image, {} of them at a relocated site{}{}",
                code.decoded,
                code.referenced.len(),
                code.stores.len(),
                code.aliased,
                code.absolute_operands,
                code.relocated_operands,
                match code.relocations_disowned {
                    Some((vouched, absolute)) => format!(
                        " (the image's code relocations vouched for {vouched} of {absolute}, fewer than half: they are not this code's, so every absolute operand counted)"
                    ),
                    None => String::new(),
                },
                if code.capped.is_some() {
                    "; every count is of the bytes decoded before the ceiling below"
                } else {
                    ""
                }
            ),
        );
    }
    if let Some(ceiling) = code.capped {
        sink.degraded(
            diagnostics::RTTI_SCAN_SUMMARY,
            "code scan",
            "code sections",
            format!(
                "the code scan stopped at {ceiling}: code past it names no object, so a slot run there ends only where the words say"
            ),
        );
    }
    // Phase 2: slot walks with the union of headers.
    let mut msvc = msvc;
    let mut itanium = itanium;
    let mut rust = rust;
    super::msvc::walk(
        module,
        &mut msvc,
        Stops {
            headers: &headers,
            referenced: &referenced,
        },
        symbols,
        memory,
        &budget,
        checkpoint,
    );
    checkpoint.check()?;
    super::itanium::walk(
        module,
        &mut itanium,
        Stops {
            headers: &headers,
            referenced: &referenced,
        },
        symbols,
        memory,
        &budget,
        checkpoint,
    );
    checkpoint.check()?;
    super::rust::walk(
        module,
        &mut rust,
        Stops {
            headers: &headers,
            referenced: &referenced,
        },
        symbols,
        memory,
        &budget,
        checkpoint,
    );
    checkpoint.check()?;
    let summaries = [
        msvc.summary.clone(),
        itanium.summary.clone(),
        rust.summary.clone(),
    ];
    founds.push((Abi::Msvc, msvc));
    founds.push((Abi::Itanium, itanium));
    founds.push((Abi::Rust, rust));

    // Merge: renumber classes, descriptors, vtables and VTTs across ABIs,
    // each list sorted by address.
    let mut abi_seen = Vec::new();
    let mut classes = Vec::new();
    let mut all_bases = Vec::new();
    let mut type_descriptors = Vec::new();
    let mut vtables = Vec::new();
    let mut vtts = Vec::new();
    for (abi, found) in founds {
        if found.classes.is_empty() && found.vtables.is_empty() && found.type_descriptors.is_empty()
        {
            continue;
        }
        // The union is checked **as each block lands**, before the next ABI's
        // ids are computed, so the refusal is a bound on the work and not
        // only on the report (review M7; each scanner has already capped
        // its own class list before doing the per-class work).
        if classes.len() + found.classes.len() > MAX_RTTI_CLASSES {
            return Err(PeRttiError::TooManyClasses {
                count: classes.len() + found.classes.len(),
                cap: MAX_RTTI_CLASSES,
            });
        }
        if vtables.len() + found.vtables.len() > MAX_RTTI_VTABLES {
            return Err(PeRttiError::TooManyVTables {
                count: vtables.len() + found.vtables.len(),
                cap: MAX_RTTI_VTABLES,
            });
        }
        abi_seen.push(abi);
        let class_offset = classes.len() as u32;
        let descriptor_offset = type_descriptors.len() as u32;
        let vtable_offset = vtables.len() as u32;
        let shift_class = |id: super::ClassId| super::ClassId(id.0 + class_offset);
        let shift_vtable = |id: VTableId| VTableId(id.0 + vtable_offset);
        for mut class in found.classes {
            class.id = shift_class(class.id);
            class.type_descriptor =
                super::TypeDescriptorId(class.type_descriptor.0 + descriptor_offset);
            for base in &mut class.bases {
                base.base = shift_class(base.base);
            }
            for vtable in &mut class.vtables {
                *vtable = shift_vtable(*vtable);
            }
            for object in &mut class.rtti_objects {
                object.class = object.class.map(shift_class);
            }
            classes.push(class);
        }
        for mut bases in found.all_bases {
            for base in &mut bases {
                base.base = shift_class(base.base);
            }
            all_bases.push(bases);
        }
        for mut descriptor in found.type_descriptors {
            descriptor.id = super::TypeDescriptorId(descriptor.id.0 + descriptor_offset);
            descriptor.class = descriptor.class.map(shift_class);
            if let super::TypeKind::Pointer { pointee, .. } = &mut descriptor.kind {
                *pointee = pointee.map(|p| super::TypeDescriptorId(p.0 + descriptor_offset));
            }
            type_descriptors.push(descriptor);
        }
        for mut vtable in found.vtables {
            vtable.id = shift_vtable(vtable.id);
            vtable.class = vtable.class.map(shift_class);
            vtable.for_base = vtable.for_base.map(shift_class);
            if let super::VTableKind::Construction {
                subobject,
                in_class,
                ..
            } = &mut vtable.kind
            {
                *subobject = shift_class(*subobject);
                *in_class = shift_class(*in_class);
            }
            vtables.push(vtable);
        }
        for mut vtt in found.vtts {
            vtt.class = shift_class(vtt.class);
            for entry in &mut vtt.entries {
                *entry = shift_vtable(*entry);
            }
            vtts.push(vtt);
        }
    }
    if budget.exhausted() {
        sink.degraded(
            diagnostics::RTTI_CEILING,
            "image slot budget",
            "type recovery",
            format!(
                "the image's joint slot budget MAX_RTTI_SLOTS_PER_IMAGE ({MAX_RTTI_SLOTS_PER_IMAGE}) ran out: the vtable it ran out inside ends with VTableEnd::ImageBudget and every run after it is empty"
            ),
        );
    }
    // Sort every list by address across the ABI blocks and renumber — the
    // pinned order is "ascending by VA", the same under `parallel` and
    // without it — rewriting every id that points into a list.
    checkpoint.check()?;
    let class_order = permutation(classes.len(), |i| classes[i].type_descriptor_va);
    let descriptor_order = permutation(type_descriptors.len(), |i| type_descriptors[i].va);
    let vtable_order = permutation(vtables.len(), |i| vtables[i].va);
    let class_map = inverse(&class_order);
    let descriptor_map = inverse(&descriptor_order);
    let vtable_map = inverse(&vtable_order);
    let map_class = |id: super::ClassId| super::ClassId(class_map[id.0 as usize] as u32);
    let map_descriptor =
        |id: super::TypeDescriptorId| super::TypeDescriptorId(descriptor_map[id.0 as usize] as u32);
    let map_vtable = |id: VTableId| VTableId(vtable_map[id.0 as usize] as u32);
    let mut classes: Vec<Class> = class_order.iter().map(|&i| classes[i].clone()).collect();
    let mut all_bases: Vec<Vec<super::BaseRef>> =
        class_order.iter().map(|&i| all_bases[i].clone()).collect();
    let mut type_descriptors: Vec<TypeDescriptor> = descriptor_order
        .iter()
        .map(|&i| type_descriptors[i].clone())
        .collect();
    let mut vtables: Vec<VTable> = vtable_order.iter().map(|&i| vtables[i].clone()).collect();
    for (index, class) in classes.iter_mut().enumerate() {
        class.id = super::ClassId(index as u32);
        class.type_descriptor = map_descriptor(class.type_descriptor);
        for base in &mut class.bases {
            base.base = map_class(base.base);
        }
        for vtable in &mut class.vtables {
            *vtable = map_vtable(*vtable);
        }
        class.vtables.sort();
        for object in &mut class.rtti_objects {
            object.class = object.class.map(map_class);
        }
    }
    for bases in &mut all_bases {
        for base in bases {
            base.base = map_class(base.base);
        }
    }
    for (index, descriptor) in type_descriptors.iter_mut().enumerate() {
        descriptor.id = super::TypeDescriptorId(index as u32);
        descriptor.class = descriptor.class.map(map_class);
        if let super::TypeKind::Pointer { pointee, .. } = &mut descriptor.kind {
            *pointee = pointee.map(map_descriptor);
        }
    }
    for (index, vtable) in vtables.iter_mut().enumerate() {
        vtable.id = VTableId(index as u32);
        vtable.class = vtable.class.map(map_class);
        vtable.for_base = vtable.for_base.map(map_class);
        if let super::VTableKind::Construction {
            subobject,
            in_class,
            ..
        } = &mut vtable.kind
        {
            *subobject = map_class(*subobject);
            *in_class = map_class(*in_class);
        }
    }
    for vtt in &mut vtts {
        vtt.class = map_class(vtt.class);
        for entry in &mut vtt.entries {
            *entry = map_vtable(*entry);
        }
    }
    vtts.sort_by_key(|v| v.va);
    checkpoint.check()?;
    let hierarchy = ClassHierarchy::build(&classes, all_bases);
    checkpoint.check()?;
    // A base chain deeper than the search will walk is named **here**, where
    // every other ceiling in this task is named, rather than left for the
    // consumer's first `paths_to` to discover (review H1: a well-formed
    // 60,000-link chain scanned clean and then killed the process). The
    // check is iterative and memoised over the graph, so it costs one pass
    // for the whole image rather than one walk per class (re-review R2).
    {
        let (count, named) = hierarchy.chains_at_or_past_the_cap(MAX_RTTI_DIAGNOSTICS_PER_CODE);
        let deep: Vec<(String, String)> = named
            .into_iter()
            .map(|(class, at)| {
                (
                    classes[class.0 as usize].name.clone(),
                    classes[at.0 as usize].name.clone(),
                )
            })
            .collect();
        for (class, at) in deep {
            sink.degraded(
                diagnostics::RTTI_CEILING,
                "base chain depth",
                format!("class `{class}`"),
                format!(
                    "the chain of direct bases below `{class}` reaches MAX_HIERARCHY_PATH_DEPTH ({MAX_HIERARCHY_PATH_DEPTH}) hops at `{at}`: ClassHierarchy::paths_to stops there, and try_paths_to says so rather than returning a short answer"
                ),
            );
        }
        if count > 0 {
            sink.note(
                diagnostics::RTTI_CEILING,
                "base chain depth summary",
                "type recovery",
                format!(
                    "{count} class(es) have a base chain at or past MAX_HIERARCHY_PATH_DEPTH ({MAX_HIERARCHY_PATH_DEPTH})"
                ),
            );
        }
    }
    sink.note(
        diagnostics::RTTI_SCAN_SUMMARY,
        "summary",
        "type recovery",
        format!(
            "scanned {} data section(s) [{}] of the {} image ({}), the MSVC reference scans also over the code section(s) [{}]: {}; {} class(es), {} vtable(s), {} type descriptor(s), {} VTT(s), {} slot(s) of the image budget",
            scanned.len(),
            scanned.join(", "),
            if module.is_64 { "PE32+" } else { "PE32" },
            module.source,
            module
                .sections
                .iter()
                .filter(|s| s.is_code && s.initialised)
                .map(|s| s.name.as_str())
                .collect::<Vec<_>>()
                .join(", "),
            summaries.join("; "),
            classes.len(),
            vtables.len(),
            type_descriptors.len(),
            vtts.len(),
            budget.spent()
        ),
    );
    // Vtables without RTTI (task P2): the `??_7` exports and the heads the
    // code stores, walked with the same stops.
    let rtti_heads: HashSet<u64> = vtables.iter().map(|v| v.va).collect();
    let rttiless = if options.skip_rttiless || options.skip_code_scan {
        super::rttiless::Found::default()
    } else {
        super::rttiless::find(
            &super::rttiless::Inputs {
                module,
                code: &code,
                stops: Stops {
                    headers: &headers,
                    referenced: &referenced,
                },
                rtti_heads: &rtti_heads,
                symbols,
                memory,
                budget: &budget,
            },
            checkpoint,
        )?
    };
    if checkpoint.poll() {
        return Err(PeRttiError::Cancelled);
    }
    if !options.skip_code_scan && !options.skip_rttiless {
        sink.note(
            diagnostics::RTTI_SCAN_SUMMARY,
            "code scan",
            "vtables without RTTI",
            format!(
                "{} vtable(s) without RTTI ({} named by a `??_7` symbol, {} installed by a store, {} bound to a class, {} shared between classes); {} stored head(s) with no slot run behind them; {} stored head(s) are RTTI vftables",
                rttiless.vtables.len(),
                rttiless.vtables.iter().filter(|v| !v.symbols.is_empty()).count(),
                rttiless.vtables.iter().filter(|v| !v.writes.is_empty()).count(),
                rttiless.vtables.iter().filter(|v| !v.classes.is_empty()).count(),
                rttiless.vtables.iter().filter(|v| v.is_shared()).count(),
                rttiless.no_run,
                rttiless.rtti_agree,
            ),
        );
    }
    if rttiless.capped {
        sink.degraded(
            diagnostics::RTTI_CEILING,
            "vtables without RTTI",
            "type recovery",
            format!(
                "the vtables without RTTI reached MAX_RTTI_VTABLES ({MAX_RTTI_VTABLES}): the heads past it were not walked"
            ),
        );
    }
    if checkpoint.poll() {
        return Err(PeRttiError::Cancelled);
    }
    let info = TypeInfo {
        image_base: module.base,
        is_64_bit: module.is_64,
        classes,
        vtables,
        type_descriptors,
        vtts,
        hierarchy,
        abi_seen,
        sections_scanned: scanned,
        rttiless: rttiless.vtables,
        diagnostics: sink.finish(),
    };
    debug_assert!(info.validate().is_ok(), "{:?}", info.validate());
    Ok(info)
}

/// The image's joint slot budget (review M7).
///
/// [`MAX_VTABLE_SLOTS`] bounds one run and [`MAX_RTTI_VTABLES`] bounds the
/// count, but their product is not a bound on the work, and both
/// whole-image ceilings were checked only after everything had been built
/// — a refusal to *report* rather than a bound on the allocation. This is
/// the budget the slot walk spends as it goes: `Cell` rather than an atomic
/// because a scanner's slot walks run on one thread (the fan-out is per
/// section, in the discovery pass).
pub(crate) struct SlotBudget {
    left: std::cell::Cell<usize>,
}

impl SlotBudget {
    pub fn new() -> Self {
        SlotBudget {
            left: std::cell::Cell::new(MAX_RTTI_SLOTS_PER_IMAGE),
        }
    }

    /// One slot, or `false` when the budget is gone.
    pub fn spend(&self) -> bool {
        let left = self.left.get();
        if left == 0 {
            return false;
        }
        self.left.set(left - 1);
        true
    }

    /// Whether the budget ran out at any point.
    pub fn exhausted(&self) -> bool {
        self.left.get() == 0
    }

    /// How many slots were spent.
    pub fn spent(&self) -> usize {
        MAX_RTTI_SLOTS_PER_IMAGE - self.left.get()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A module of two sections — `.text` at 0x1000 (code) and `.rdata` at
    /// 0x2000 (a run of pointers) — for the slot walk's own tests. The run
    /// holds two pointers into `.text` that `fids` lists (methods), then one
    /// into `.text` that it does not (a pointer to a string the linker
    /// merged into the code section: `ucrtbase.dll`'s x86 shape), then a
    /// zero.
    fn module_with_a_run(fids: Option<&[u32]>) -> Module<'static> {
        let base = 0x1_4000_0000u64;
        let code = vec![0xC3u8; 0x1000];
        let mut data = vec![0u8; 0x1000];
        for (index, target) in [0x1000u32, 0x1010, 0x1800].iter().enumerate() {
            data[index * 8..index * 8 + 8]
                .copy_from_slice(&(base + u64::from(*target)).to_le_bytes());
        }
        Module {
            base,
            is_64: true,
            size_of_image: 0x3000,
            sections: vec![
                SectionView {
                    name: ".text".to_string(),
                    rva: 0x1000,
                    bytes: SectionBytes::whole(Cow::Owned(code)),
                    is_code: true,
                    initialised: true,
                    scanned: false,
                    writable: false,
                },
                SectionView {
                    name: ".rdata".to_string(),
                    rva: 0x2000,
                    bytes: SectionBytes::whole(Cow::Owned(data)),
                    is_code: false,
                    initialised: true,
                    scanned: true,
                    writable: false,
                },
            ],
            functions: Vec::new(),
            functions_refused: None,
            exports: HashMap::new(),
            imports: Vec::new(),
            imports_refused: None,
            imports_unnamed: Vec::new(),
            missing: Vec::new(),
            holes: Vec::new(),
            facts_refused: Vec::new(),
            source: "test",
            rich_verified: false,
            guard_fids: fids.map(|list| list.iter().copied().collect()),
            code_relocations: None,
            data_pointers: Vec::new(),
        }
    }

    /// Wave 6 task 11b fix round 2 (re-review N4): the slot walk stops at
    /// the first word the image's Guard CF function table does not list —
    /// every virtual function is address-taken — and walks on exactly as
    /// before on an image that has no such table. Held here, on a crafted
    /// module, so the rule does not depend on which PDBs a host's symbol
    /// store happens to hold.
    #[test]
    fn the_slot_walk_stops_at_a_word_the_guard_cf_table_does_not_list() {
        let headers = HashSet::new();
        let accept = |_: u64, _: u64| None;
        let budget = SlotBudget::new();
        let start = 0x1_4000_2000u64;

        let listed = module_with_a_run(Some(&[0x1000, 0x1010]));
        let (slots, end) = listed.walk_slots(
            start,
            Stops {
                headers: &headers,
                referenced: &HashSet::new(),
            },
            &accept,
            None,
            None,
            &budget,
        );
        assert_eq!(
            slots.iter().map(|s| s.va).collect::<Vec<_>>(),
            vec![0x1_4000_1000, 0x1_4000_1010],
            "the two listed methods, and nothing after them"
        );
        assert_eq!(
            end,
            VTableEnd::NotAddressTaken {
                at: start + 16,
                value: 0x1_4000_1800
            }
        );

        let unlisted = module_with_a_run(None);
        let (slots, end) = unlisted.walk_slots(
            start,
            Stops {
                headers: &headers,
                referenced: &HashSet::new(),
            },
            &accept,
            None,
            None,
            &budget,
        );
        assert_eq!(
            slots.len(),
            3,
            "an image with no Guard CF table is walked exactly as before: {end:?}"
        );
        assert!(
            matches!(end, VTableEnd::NotCode { .. }),
            "and ends where it always did: {end:?}"
        );
    }

    /// Task P2: the slot walk stops at a word the code names as data — the
    /// next object (`mfc140u.dll`'s `messageMap` after a vftable) — and not
    /// at the start, which code names as the vtable itself.
    #[test]
    fn the_slot_walk_stops_at_a_word_the_code_names() {
        let headers = HashSet::new();
        let accept = |_: u64, _: u64| None;
        let budget = SlotBudget::new();
        let start = 0x1_4000_2000u64;
        let module = module_with_a_run(None);
        let referenced: HashSet<u64> = [start, start + 16].into_iter().collect();
        let (slots, end) = module.walk_slots(
            start,
            Stops {
                headers: &headers,
                referenced: &referenced,
            },
            &accept,
            None,
            None,
            &budget,
        );
        assert_eq!(slots.len(), 2, "cut before the named word: {end:?}");
        assert_eq!(end, VTableEnd::Referenced { at: start + 16 });
        // A named word past the run's own end changes nothing.
        let referenced: HashSet<u64> = [start + 32].into_iter().collect();
        let (slots, end) = module.walk_slots(
            start,
            Stops {
                headers: &headers,
                referenced: &referenced,
            },
            &accept,
            None,
            None,
            &budget,
        );
        assert_eq!(slots.len(), 3);
        assert!(matches!(end, VTableEnd::NotCode { .. }), "{end:?}");
    }

    /// Task ARCH-AUDIT-3d: a word the source does not hold ends the run
    /// with `NotRead` — not with `NotCode { value: 0 }`, a value nobody read.
    #[test]
    fn the_slot_walk_stops_at_a_word_the_source_does_not_hold() {
        let mut module = module_with_a_run(None);
        module.missing = vec![(".rdata".to_string(), 0x2010, 0x1ff0)];
        module.holes = holes_of(&module.missing);
        let start = 0x1_4000_2000u64;
        let (slots, end) = module.walk_slots(
            start,
            Stops {
                headers: &HashSet::new(),
                referenced: &HashSet::new(),
            },
            &|_: u64, _: u64| None,
            None,
            None,
            &SlotBudget::new(),
        );
        assert_eq!(slots.len(), 2);
        assert_eq!(end, VTableEnd::NotRead { at: start + 16 });
        assert!(module.held(start, 16) && !module.held(start + 8, 16));
        assert_eq!(module.hole_end(start + 16, 8), Some(0x1_4000_4000));
    }

    use crate::parsed_image::pe_fixture::{
        DATA_RVA, Fixture, LOAD_CONFIG_64_THROUGH_GUARD_FLAGS, LoadConfig, PREFERRED_BASE_64,
        RELOC_RVA, Section, TEXT_RVA, build_load_config_blob,
    };
    use remu64::memory::{MemoryTrait, OwnedMemory};

    fn u32_at(bytes: &[u8], at: usize) -> u32 {
        u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap())
    }

    /// `file` (a fixture, its NT headers at 0x40) with 0x400 bytes of DOS
    /// stub put before its NT headers — `e_lfanew` 0x440, `SizeOfHeaders`
    /// and every raw pointer moved on by 0x400 — and a Rich block whose key
    /// verifies at 0x400..0x420, past the first 0x400 bytes of the image.
    /// The checksum is the rule the `pe_rich` module doc states, written
    /// out here again.
    fn with_a_rich_block_past_0x400(file: &[u8]) -> Vec<u8> {
        const SHIFT: usize = 0x400;
        let old = u32_at(file, 0x3c) as usize;
        let mut out = file[..old].to_vec();
        out.resize(old + SHIFT, 0);
        out.extend_from_slice(&file[old..]);
        let lfanew = old + SHIFT;
        out[0x3c..0x40].copy_from_slice(&(lfanew as u32).to_le_bytes());
        let optional = lfanew + 24;
        let headers = u32_at(&out, optional + 60) + SHIFT as u32;
        out[optional + 60..optional + 64].copy_from_slice(&headers.to_le_bytes());
        let count = u16::from_le_bytes([out[lfanew + 6], out[lfanew + 7]]) as usize;
        let optional_size = u16::from_le_bytes([out[lfanew + 20], out[lfanew + 21]]) as usize;
        for index in 0..count {
            let at = optional + optional_size + 40 * index + 20;
            let raw = u32_at(&out, at);
            if raw != 0 {
                out[at..at + 4].copy_from_slice(&(raw + SHIFT as u32).to_le_bytes());
            }
        }
        let dans = SHIFT;
        let (comp_id, uses) = (0x0104_8FD3u32, 7u32);
        let mut key = dans as u32;
        for (i, &byte) in out[..dans].iter().enumerate() {
            if !(0x3c..0x40).contains(&i) {
                key = key.wrapping_add(u32::from(byte).rotate_left((i % 32) as u32));
            }
        }
        key = key.wrapping_add(comp_id.rotate_left(uses % 32));
        let words = [
            0x536E_6144 ^ key,
            key,
            key,
            key,
            comp_id ^ key,
            uses ^ key,
            0x6863_6952,
            key,
        ];
        for (i, word) in words.iter().enumerate() {
            out[dans + 4 * i..dans + 4 * i + 4].copy_from_slice(&word.to_le_bytes());
        }
        out
    }

    /// E6 (task ARCH-AUDIT-3d): the Rich header is looked for where the
    /// headers say it can be — up to `e_lfanew`, bounded by
    /// `MAX_RICH_HEADER_SCAN` — on both doors; the memory door read a fixed
    /// 0x400 bytes.
    #[test]
    fn the_rich_header_is_read_to_e_lfanew_on_both_doors() {
        let file = with_a_rich_block_past_0x400(
            &Fixture::x64()
                .section(Section::text(vec![0xC3; 0x40]))
                .build(),
        );
        assert!(
            crate::pe_rich::read_rich_header(&file).is_some_and(|rich| rich.checksum_ok),
            "the block verifies"
        );
        let image = PeImage::load(&file).unwrap();
        let mut memory = OwnedMemory::new();
        image.map_into(&mut memory).unwrap();
        let options = RecoverOptions::new();
        assert!(Module::from_image(&image, &options).unwrap().rich_verified);
        assert!(
            Module::from_mapped(
                &MappedModule::new(&memory, image.base()).unwrap(),
                &memory,
                &options,
                &Checkpoint::never()
            )
            .unwrap()
            .rich_verified,
            "the memory door reads the Rich block where the file door does"
        );
    }

    /// How often [`Module::from_mapped`] asks a never-cancelling probe over
    /// an image whose `.text` is `pages` pages of code.
    fn section_read_asks(pages: usize) -> usize {
        let file = Fixture::x64()
            .size_of_image(((pages + 1) * 0x1000) as u32)
            .section(Section::text(vec![0xC3; pages * 0x1000]))
            .build();
        let image = PeImage::load(&file).unwrap();
        let mut memory = OwnedMemory::new();
        image.map_into(&mut memory).unwrap();
        let asked = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let seen = asked.clone();
        let probe: crate::cancel::CancelProbe = std::sync::Arc::new(move || {
            seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            false
        });
        let checkpoint = Checkpoint::new(Some(&probe));
        let mapped = MappedModule::new(&memory, image.base()).unwrap();
        drop(Module::from_mapped(&mapped, &memory, &RecoverOptions::new(), &checkpoint).unwrap());
        asked.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Task CANCEL-COLD-GAPS: a memory that lends a section's region whole
    /// hands the section read one chunk, and the zero-page check over it
    /// touches every page; on a dump mapped for the first time each touch is
    /// a page fault, and the probe went unasked for 110 to 170 ms before the
    /// first ask of the Chromium image's type recovery and pointer-table
    /// scan. Each page checked is a tick of the stride now: 4,096 more pages
    /// are at least four more asks (one per `PER_ITEM` pages).
    #[test]
    fn the_section_read_asks_per_page_checked_not_per_chunk() {
        let (small, large) = (section_read_asks(1), section_read_asks(1 + 4096));
        let more = 4096 / cancel::PER_ITEM as usize;
        assert!(
            large >= small + more,
            "4,096 more pages of one section made {} more asks ({small} for one page, {large} for 4,097), not at least {more}: the zero-page check over a section lent whole runs without asking",
            large.saturating_sub(small)
        );
    }

    /// An x64 image with a Guard CF function table of two entries in `.data`
    /// (its own page) and a `.reloc` of one `DIR64` site in `.text`.
    fn image_with_guard_and_relocations() -> Vec<u8> {
        let base = PREFERRED_BASE_64;
        let config = LoadConfig {
            size: LOAD_CONFIG_64_THROUGH_GUARD_FLAGS,
            security_cookie: 0,
            se_handler_table: (0, 0),
            guard_cf_check_function_pointer: 0,
            guard_cf_function_table: (base + u64::from(DATA_RVA), 2),
            guard_flags: 0,
        };
        let mut table = Vec::new();
        table.extend_from_slice(&TEXT_RVA.to_le_bytes());
        table.extend_from_slice(&(TEXT_RVA + 0x10).to_le_bytes());
        Fixture::x64()
            .section(Section::text(vec![0xC3; 0x40]))
            .load_config(&build_load_config_blob(true, &config))
            .section(Section::data(table))
            .reloc_block(TEXT_RVA, &[(10, 0x8)])
            .build()
    }

    /// E6 (task ARCH-AUDIT-3d): a Guard CF table or a relocation directory
    /// the memory does not hold is named in a `Degraded` diagnostic, on the
    /// memory door and on the file door over the image read back out of
    /// that memory. Before, both doors lost the facts in silence.
    #[test]
    fn a_guard_table_or_relocation_directory_not_held_is_named_on_both_doors() {
        let file = image_with_guard_and_relocations();
        let image = PeImage::load(&file).unwrap();
        let base = image.base();
        let mut memory = OwnedMemory::new();
        image.map_into(&mut memory).unwrap();
        // The fixture exercises both facts.
        let mapped = MappedModule::new(&memory, base).unwrap();
        let whole = Module::from_mapped(
            &mapped,
            &memory,
            &RecoverOptions::new(),
            &Checkpoint::never(),
        )
        .unwrap();
        assert_eq!(
            whole.guard_fids,
            Some([TEXT_RVA, TEXT_RVA + 0x10].into_iter().collect())
        );
        assert_eq!(whole.code_relocations, Some(vec![TEXT_RVA + 8]));
        drop(whole);
        for (page, words) in [
            (DATA_RVA, "Guard CF function table"),
            (RELOC_RVA, "base relocation"),
        ] {
            let mut holed = OwnedMemory::new();
            image.map_into(&mut holed).unwrap();
            holed.unmap(base + u64::from(page), 0x1000).unwrap();
            let read_back = PeImage::from_mapped_memory(&holed, base).unwrap();
            for (door, info) in [
                (
                    "memory",
                    crate::rtti::recover_types_from_memory_typed(&holed, base, None).unwrap(),
                ),
                (
                    "read back",
                    crate::rtti::recover_types_typed(&read_back, None).unwrap(),
                ),
            ] {
                assert!(
                    info.diagnostics
                        .degraded()
                        .iter()
                        .any(|d| d.message.contains(words)),
                    "{door} door, the page at RVA {page:#x} removed: no Degraded diagnostic names the {words}: {:#?}",
                    info.diagnostics
                );
            }
        }
    }

    /// Review M4 (task R38 fix round 1): each note in `imports_unnamed` is
    /// written at its own code. The arm that wrote `PE0120` for every note
    /// but `ChainEnded` named a delay-load descriptor left out as a
    /// descriptor whose names the loader overwrote.
    #[test]
    fn each_unnamed_import_note_is_written_at_its_own_code() {
        let mut module = module_with_a_run(None);
        module.imports_unnamed = vec![
            ImportNote::NoNameTable {
                descriptor: 0,
                library: "a.dll".to_string(),
                first_thunk: 0x2000,
                slots: 1,
                slot_width: 8,
            },
            ImportNote::ChainEnded {
                descriptor: 1,
                library: None,
                name_rva: 0,
                first_thunk: 0x2008,
            },
            ImportNote::DelayDescriptorSkipped {
                descriptor: 2,
                library: None,
                name_rva: 0,
                iat_rva: 0x2010,
                attributes: 1,
            },
        ];
        let info = recover(
            &module,
            None,
            &RecoverOptions::default(),
            None,
            &Checkpoint::never(),
        )
        .expect("not cancelled");
        // Each with its own subject: a delay-load note is a delay-load
        // descriptor (review of fix round 1, N7).
        let written: Vec<(&str, &str)> = info
            .diagnostics
            .iter()
            .filter(|e| e.subject.ends_with(" descriptor"))
            .map(|e| (e.code, e.subject.as_str()))
            .collect();
        assert_eq!(
            written,
            [
                (diagnostics::IMPORT_DESCRIPTOR_UNNAMED, "import descriptor"),
                (diagnostics::IMPORT_CHAIN_ENDED, "import descriptor"),
                (
                    diagnostics::DELAY_DESCRIPTOR_SKIPPED,
                    "delay-load descriptor"
                ),
            ]
        );
    }
}
