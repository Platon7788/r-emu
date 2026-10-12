//! The module view every scanner reads through — one shape over a
//! [`PeImage`] and over a module mapped in guest memory — the slot walk
//! every ABI shares, the diagnostics sink with its per-code cap, and the
//! orchestration: discover every ABI's headers first, then walk slots with
//! the union of headers as the stop set, then sort by VA.

use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::ops::{Deref, Range};
use std::sync::Arc;

use remu64::memory::{MemoryTrait, Stretch};

use super::{
    Abi, Class, ClassHierarchy, PeRttiError, RecoverOptions, Slot, SlotKind, SymbolLookup,
    TypeDescriptor, TypeInfo, VTable, VTableEnd, VTableId, Vtt,
};
use crate::cancel::{self, Checkpoint};
use crate::diagnostics::{self, Diagnostics, Refusal, Severity};
use crate::limits::{
    MAX_HIERARCHY_PATH_DEPTH, MAX_RTTI_CLASSES, MAX_RTTI_DIAGNOSTICS_PER_CODE,
    MAX_RTTI_NAME_LENGTH, MAX_RTTI_SLOTS_PER_IMAGE, MAX_RTTI_VTABLES, MAX_VTABLE_SLOTS,
};
use crate::parsed_image::ParsedImage;
use crate::pe_exception::{PeRuntimeFunction, lookup_runtime_function};
use crate::pe_image::{MACHINE_AMD64, MACHINE_I386, PeImage, mapped_headers};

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
/// The page a dump's module is read at.
const PAGE: u32 = 0x1000;

/// A page range of a section the memory does not hold, joined to the range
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

/// The bytes the Rich header is looked for in: the image from its start to
/// `e_lfanew`, at most [`MAX_RICH_HEADER_SCAN`](crate::limits::MAX_RICH_HEADER_SCAN)
/// — the window `pe_rich` takes of a file — borrowed from the headers (task
/// FUZZ-F1: the image is not one slice).
fn rich_window(image: &PeImage) -> Cow<'_, [u8]> {
    let bytes = image.image();
    let end = bytes
        .read_u32(0x3c)
        .map_or(0, |e_lfanew| e_lfanew as usize)
        .min(bytes.len())
        .min(crate::limits::MAX_RICH_HEADER_SCAN);
    bytes.get(0..end).unwrap_or_default()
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

/// One segment's bytes: borrowed from an image, owned, or a range of pages
/// read out of guest memory that every section claiming them shares (task
/// FUZZ-F1 fix round 1, addendum 3: 4,096 section headers over one 16 KiB
/// region of a dump were 4,096 copies of it, 136 MB at the peak).
pub(crate) enum Segment<'a> {
    /// Borrowed from an image, or owned.
    Cow(Cow<'a, [u8]>),
    /// `range` of pages read once.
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
    /// Import descriptors of a module read back from memory whose names the
    /// loader overwrote (no lookup table): their slots are not in `imports`,
    /// and each sentence says which (R2 fix round 1, I1; `PE0120`).
    pub imports_unnamed: Vec<String>,
    /// `(section, rva, length)` ranges a dump did not hold, read as zero.
    pub missing: Vec<(String, u32, u32)>,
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

/// Every RVA `image`'s `GuardCFFunctionTable` lists, or `None` when it has
/// none (or its reader refuses it — an unlisted table is no evidence).
/// `checkpoint` is asked every [`cancel::PER_ITEM`] inserts: `msedge.dll`
/// lists 345,850, whose set took 14–20 ms to build between two asks (fix
/// round 4, measured); `Err` once it says the call is cancelled.
pub(crate) fn guard_fids(
    image: &PeImage,
    checkpoint: &Checkpoint<'_>,
) -> Result<Option<HashSet<u32>>, cancel::Cancelled> {
    use crate::pe_load_config::{GuardTable, read_guard_table};
    let Some(entries) = read_guard_table(image, GuardTable::CfFunction)
        .ok()
        .filter(|entries| !entries.is_empty())
    else {
        return Ok(None);
    };
    let mut fids = HashSet::with_capacity(entries.len());
    let mut stride = checkpoint.stride(cancel::PER_ITEM);
    for entry in &entries {
        if stride.tick() {
            return Err(cancel::Cancelled);
        }
        fids.insert(entry.rva);
    }
    Ok(Some(fids))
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

/// [`RelocationFacts`] of `image`. Asked every [`cancel::PER_ITEM`] entries.
pub(crate) fn relocation_facts(
    image: &PeImage,
    checkpoint: &Checkpoint<'_>,
) -> Result<RelocationFacts, cancel::Cancelled> {
    use crate::pe_relocations::{
        IMAGE_REL_BASED_DIR64, IMAGE_REL_BASED_HIGHLOW, relocation_blocks,
    };
    let Ok((blocks, _)) = relocation_blocks(image) else {
        return Ok(RelocationFacts::default());
    };
    let mut data_pointers = Vec::new();
    // The code sections as sorted, disjoint ranges, searched by halving: a
    // hostile table of many sections costs a logarithm per entry.
    let mut code: Vec<(u32, u32)> = image
        .sections()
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
    let mut sites = Vec::new();
    let mut stride = checkpoint.stride(cancel::PER_ITEM);
    for block in &blocks {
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
            let word = if kind == IMAGE_REL_BASED_DIR64 {
                image.image().read_u64(rva as usize)
            } else {
                image.image().read_u32(rva as usize).map(u64::from)
            };
            if let Some(value) = word
                && value.wrapping_sub(image.base()) < image.size_of_image()
            {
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
    /// exception directory, the exports, the Rich header with the Guard CF
    /// table, the imports: each read whole (a context's directory is never
    /// left half read), and each about 10 ms on `msedge.dll`. Before this
    /// the four ran into the first scan's first ask in one piece: 35 ms
    /// nominal, 62 ms on a loaded host (fix round 2, measured). Once
    /// cancelled the module is not built and the caller refuses.
    pub(crate) fn from_parsed_under(
        parsed: &ParsedImage<'a>,
        options: &RecoverOptions,
        checkpoint: &Checkpoint<'_>,
    ) -> Result<Self, PeRttiError> {
        let image: &'a PeImage = parsed.image();
        let machine = image.machine();
        if machine != MACHINE_AMD64 && machine != MACHINE_I386 {
            return Err(PeRttiError::UnsupportedMachine { machine });
        }
        let is_64 = image.is_64_bit();
        let mut sections = Vec::new();
        // Asked per run (task K3h): a relocated image's runs are split at
        // every patched word, millions on a Chromium image mapped at its
        // dump's base, which held the probe unasked for 190 ms here.
        let mut runs = checkpoint.stride(crate::cancel::PER_ITEM);
        for section in image.sections() {
            let start = section.rva as usize;
            let end = start
                .saturating_add(section.mapped_size as usize)
                .min(image.image().len());
            // The section's present bytes, borrowed from the image (task
            // FUZZ-F1): its zero fill is not copied.
            let mut segments = Vec::new();
            for (rva, bytes) in image.image().runs(start..end) {
                if runs.tick() {
                    return Err(crate::cancel::Cancelled.into());
                }
                segments.push((rva - start, Segment::Cow(Cow::Borrowed(bytes))));
            }
            let is_code = section.characteristics & SCN_EXECUTE != 0;
            sections.push(SectionView {
                name: section.name.clone(),
                rva: section.rva,
                bytes: SectionBytes::new(end.saturating_sub(start), segments),
                is_code,
                initialised: section.characteristics & SCN_UNINITIALIZED == 0
                    && section.raw_size != 0,
                scanned: should_scan(section.characteristics, section.raw_size, options),
                writable: section.characteristics & SCN_WRITE != 0,
            });
        }
        checkpoint.check()?;
        let (functions, functions_refused) = if is_64 {
            match parsed.exception_directory() {
                Ok(functions) => (functions.to_vec(), None),
                // The sentence the `anyhow` door gave, word for word.
                Err(error) => (
                    Vec::new(),
                    Some(format!("{:#}", anyhow::Error::from(error.clone()))),
                ),
            }
        } else {
            (Vec::new(), None)
        };
        checkpoint.check()?;
        let exports = parsed
            .exports()
            .map(|exports| crate::pe_exports::named_addresses(exports, image.base()))
            .unwrap_or_default();
        checkpoint.check()?;
        let guard_fids = guard_fids(image, checkpoint)?;
        let mut module = Module {
            base: image.base(),
            is_64,
            size_of_image: image.size_of_image() as u32,
            sections,
            functions,
            functions_refused,
            exports,
            imports: Vec::new(),
            imports_refused: None,
            imports_unnamed: Vec::new(),
            missing: Vec::new(),
            source: "file",
            rich_verified: crate::pe_rich::read_rich_header(&rich_window(image))
                .is_some_and(|rich| rich.checksum_ok),
            guard_fids,
            code_relocations: None,
            data_pointers: Vec::new(),
        };
        if !options.skip_code_scan {
            let facts = relocation_facts(image, checkpoint)?;
            module.code_relocations = facts.code_sites;
            module.data_pointers = facts.data_pointers;
        }
        module.functions.sort_by_key(|f| f.begin);
        checkpoint.check()?;
        let listed = parsed
            .imports_with_notes()
            .map_err(|error| format!("{:#}", anyhow::Error::from(error.clone())));
        let (imports, refused, unnamed) =
            import_slots(image.base(), listed, |va| module.read_ptr(va));
        module.imports = imports;
        module.imports_refused = refused;
        module.imports_unnamed = unnamed;
        Ok(module)
    }

    /// The module mapped at `base`, its sections read page by page and its
    /// image loaded once for the Guard CF table and the imports. Asks
    /// `checkpoint` every [`cancel::PER_READ`] pages and inside the load
    /// (task R8: `msedge.dll`'s 333 MB are a quarter of a second of reads);
    /// once cancelled the module is not the memory's, and the caller
    /// refuses the call.
    pub fn from_memory(
        memory: &dyn MemoryTrait,
        base: u64,
        options: &RecoverOptions,
        checkpoint: &Checkpoint<'_>,
    ) -> Result<Self, PeRttiError> {
        let headers = mapped_headers(memory, base).map_err(|error| PeRttiError::Headers {
            reason: format!("{error:#}"),
        })?;
        let is_64 = headers.is_64_bit;
        // The section table follows the optional header:
        // `SizeOfOptionalHeader` is the u16 four bytes before it (the last
        // field of `IMAGE_FILE_HEADER`).
        let optional_size = memory
            .read_u16(base + u64::from(headers.optional_header_rva) - 4)
            .map_err(|error| PeRttiError::Headers {
                reason: format!("SizeOfOptionalHeader: {error}"),
            })?;
        let table = base + u64::from(headers.optional_header_rva) + u64::from(optional_size);
        let machine = memory
            .read_u16(base + u64::from(headers.optional_header_rva) - 20)
            .map_err(|error| PeRttiError::Headers {
                reason: format!("Machine: {error}"),
            })?;
        if machine != MACHINE_AMD64 && machine != MACHINE_I386 {
            return Err(PeRttiError::UnsupportedMachine { machine });
        }
        // The section table first; the pages after, each read once however
        // many sections claim it (task FUZZ-F1 fix round 1, addendum 3: a
        // table may point any number of sections at one region, and a read
        // per section held one copy of it per section).
        struct Header {
            name: String,
            rva: u32,
            end: u32,
            raw_size: u32,
            raw_pointer: u32,
            characteristics: u32,
            scanned: bool,
            is_code: bool,
        }
        let mut table_entries = Vec::new();
        for index in 0..headers.section_count {
            let header = table + u64::from(index) * 40;
            let mut raw = [0u8; 40];
            memory
                .read(header, &mut raw)
                .map_err(|error| PeRttiError::Headers {
                    reason: format!("section header {index}: {error}"),
                })?;
            let name_len = raw[..8].iter().position(|&b| b == 0).unwrap_or(8);
            let name = String::from_utf8_lossy(&raw[..name_len]).into_owned();
            let virtual_size = u32::from_le_bytes(raw[8..12].try_into().unwrap());
            let rva = u32::from_le_bytes(raw[12..16].try_into().unwrap());
            let raw_size = u32::from_le_bytes(raw[16..20].try_into().unwrap());
            let raw_pointer = u32::from_le_bytes(raw[20..24].try_into().unwrap());
            let characteristics = u32::from_le_bytes(raw[36..40].try_into().unwrap());
            let extent = virtual_size.max(raw_size);
            let extent = extent.div_ceil(PAGE).saturating_mul(PAGE);
            let end = rva.saturating_add(extent).min(headers.size_of_image);
            if end <= rva {
                continue;
            }
            table_entries.push(Header {
                name,
                rva,
                end,
                raw_size,
                raw_pointer,
                characteristics,
                scanned: should_scan(characteristics, raw_size, options),
                is_code: characteristics & SCN_EXECUTE != 0,
            });
        }
        // The module's pages read as an image, once: for the Guard CF table
        // and for the import reader (task R8: this was two loads of the same
        // pages, 274 ms each for `msedge.dll`).
        let as_image = crate::pe_image::PeImage::from_mapped_memory_under(memory, base, checkpoint);
        // Asked after the load and after each of the table reads that
        // follow (fix round 2: the load's tail after its last ask, the
        // exception directory — 7 ms — and the Guard CF table — 8 ms — ran
        // into the first scan's first ask, 47 ms in one piece on a fresh
        // mapping of `msedge.dll`, 147 ms on a loaded host). Two thirds of a
        // gigabyte of pages, the image and the sections, are freed off the
        // caller's thread when it says so (task R8: 11 ms each).
        let refuse = |as_image| {
            checkpoint.bury(as_image);
            Err(PeRttiError::Cancelled)
        };
        if checkpoint.poll() {
            return refuse(as_image);
        }
        let (functions, functions_refused) = if is_64 {
            match crate::pe_exception::read_pe_exception_directory_from_memory(memory, base) {
                Ok(functions) => (functions, None),
                Err(error) => (Vec::new(), Some(format!("{error:#}"))),
            }
        } else {
            (Vec::new(), None)
        };
        if checkpoint.poll() {
            return refuse(as_image);
        }
        let exports = crate::pe_exports::read_pe_exports_from_memory(memory, base)
            .map(|exports| crate::pe_exports::named_addresses(&exports, base))
            .unwrap_or_default();
        let guard_fids = match as_image
            .as_ref()
            .ok()
            .map(|image| guard_fids(image, checkpoint))
        {
            Some(Err(cancel::Cancelled)) => return refuse(as_image),
            Some(Ok(fids)) => fids,
            None => None,
        };
        let relocations = match as_image
            .as_ref()
            .ok()
            .filter(|_| !options.skip_code_scan)
            .map(|image| relocation_facts(image, checkpoint))
        {
            Some(Err(cancel::Cancelled)) => return refuse(as_image),
            Some(Ok(facts)) => facts,
            None => RelocationFacts::default(),
        };
        // The one import reader, over the module's pages read as an image;
        // each slot's value is what the memory holds (a dump's bound
        // address).
        let listed = as_image
            .as_ref()
            .map_err(|error| format!("{error:#}"))
            .and_then(|image| {
                crate::pe_imports::read_pe_imports_with_notes(image)
                    .map_err(|error| format!("{error:#}"))
            });
        // The pages read as an image are done with before the sections are
        // read (fix round 2, I3: the two together held 51.6 MB for 65,535
        // sections of a 2.6 MB file, over the bound the file gives): a third
        // of a gigabyte for `msedge.dll`, freed off the caller's thread when
        // the call can be cancelled (fix round 4, measured with the page
        // copy's free: 31–52 ms).
        checkpoint.release(as_image);
        // The ranges read: the union of the sections a scan reads, sorted,
        // touching ranges joined.
        let mut wanted: Vec<(u32, u32)> = table_entries
            .iter()
            .filter(|entry| entry.scanned || entry.is_code)
            .map(|entry| (entry.rva, entry.end))
            .collect();
        wanted.sort_unstable();
        let mut ranges: Vec<(u32, u32)> = Vec::new();
        for (start, end) in wanted {
            match ranges.last_mut() {
                Some(last) if start <= last.1 => last.1 = last.1.max(end),
                _ => ranges.push((start, end)),
            }
        }
        // The pages the memory holds that hold something (task FUZZ-F1): a
        // page of zeros, or one the memory does not hold, is zero fill no
        // run stores. What this costs is the non-zero pages of the ranges,
        // whatever the section headers claim — and a page the memory holds
        // more than once (sections over one raw range of the file) is held
        // once (fix round 3, IMP-2: a `PageReader` over the claims the section
        // table makes on the file). `absent` is the `(rva, length)`
        // ranges the memory does not hold.
        let mut pages = crate::sparse_image::PageReader::new(
            table_entries
                .iter()
                .map(|entry| crate::sparse_image::Claim {
                    rva: entry.rva,
                    raw_len: entry.raw_size,
                    file: entry.raw_pointer,
                })
                .collect(),
        );
        let mut absent: Vec<(u32, u32)> = Vec::new();
        let note_absent = |absent: &mut Vec<(u32, u32)>, at: u32, len: u32| match absent.last_mut()
        {
            Some((start, length)) if *start + *length == at => *length += len,
            _ => absent.push((at, len)),
        };
        let mut stride = checkpoint.stride(cancel::PER_READ);
        let mut page = [0u8; PAGE as usize];
        for (start, end) in ranges {
            let mut at = start;
            while at < end {
                if stride.tick() {
                    checkpoint.bury(pages);
                    return Err(PeRttiError::Cancelled);
                }
                // What the memory knows without a read (task FUZZ-F1 round
                // 1): whole pages it does not map are one absent range, and
                // whole pages it maps as zeros are zero fill — each stepped
                // over in one move, so the walk's work follows the pages the
                // memory holds, not the extent the section headers claim.
                let whole_pages_to = |stretch_end: u64| {
                    let stop = stretch_end.saturating_sub(base).min(u64::from(end));
                    let stop = u32::try_from(stop).unwrap_or(end);
                    let stop = start + (stop.saturating_sub(start) / PAGE) * PAGE;
                    (stop > at).then_some(stop)
                };
                match memory.stretch_at(base + u64::from(at)) {
                    Stretch::Absent { end: gone } => {
                        if let Some(stop) = whole_pages_to(gone) {
                            note_absent(&mut absent, at, stop - at);
                            at = stop;
                            continue;
                        }
                    }
                    Stretch::Zero { end: zero } => {
                        if let Some(stop) = whole_pages_to(zero) {
                            at = stop;
                            continue;
                        }
                    }
                    _ => {}
                }
                let len = PAGE.min(end - at);
                let into = &mut page[..len as usize];
                if memory.read(base + u64::from(at), into).is_err() {
                    note_absent(&mut absent, at, len);
                } else if into.iter().any(|&b| b != 0) {
                    pages.push(at, into);
                }
                at += len;
            }
        }
        let held = pages.into_runs();
        // Each section: the runs and absent ranges inside its extent, the
        // runs shared rather than copied.
        let mut sections = Vec::with_capacity(table_entries.len());
        let mut missing = Vec::new();
        for entry in table_entries {
            let Header {
                name,
                rva,
                end,
                raw_size,
                raw_pointer: _,
                characteristics,
                scanned,
                is_code,
            } = entry;
            let mut segments: Vec<(usize, Segment<'_>)> = Vec::new();
            if scanned || is_code {
                let first = held
                    .partition_point(|(at, _, range)| *at as usize + range.len() <= rva as usize);
                for (at, pages, range) in &held[first..] {
                    if *at >= end {
                        break;
                    }
                    let (at, run_end) = (*at as usize, *at as usize + range.len());
                    let from = at.max(rva as usize);
                    let to = run_end.min(end as usize);
                    segments.push((
                        from - rva as usize,
                        Segment::Shared(
                            Arc::clone(pages),
                            range.start + (from - at)..range.start + (to - at),
                        ),
                    ));
                }
                let first = absent.partition_point(|(at, len)| at + len <= rva);
                for &(at, len) in &absent[first..] {
                    if at >= end {
                        break;
                    }
                    let from = at.max(rva);
                    let to = (at + len).min(end);
                    note_missing(&mut missing, &name, from, to - from);
                }
            }
            sections.push(SectionView {
                name,
                rva,
                bytes: SectionBytes::new((end - rva) as usize, segments),
                is_code,
                initialised: characteristics & SCN_UNINITIALIZED == 0 && raw_size != 0,
                scanned,
                writable: characteristics & SCN_WRITE != 0,
            });
        }
        drop(held);
        let mut module = Module {
            base,
            is_64,
            size_of_image: headers.size_of_image,
            sections,
            functions,
            functions_refused,
            exports,
            imports: Vec::new(),
            imports_refused: None,
            imports_unnamed: Vec::new(),
            missing,
            source: "memory",
            rich_verified: {
                // The Rich block sits between the DOS stub and `e_lfanew`,
                // inside the first page of the mapped headers.
                let mut page = vec![0u8; 0x400];
                memory.read(base, &mut page).is_ok()
                    && crate::pe_rich::read_rich_header(&page).is_some_and(|rich| rich.checksum_ok)
            },
            guard_fids,
            code_relocations: relocations.code_sites,
            data_pointers: relocations.data_pointers,
        };
        module.functions.sort_by_key(|f| f.begin);
        if checkpoint.poll() {
            module.bury(checkpoint);
            return Err(PeRttiError::Cancelled);
        }
        let listed = listed
            .as_ref()
            .map(|(imports, notes)| (&imports[..], &notes[..]))
            .map_err(Clone::clone);
        let width = module.width();
        let (imports, refused, unnamed) = import_slots(base, listed, |va| {
            let mut word = [0u8; 8];
            memory.read(va, &mut word[..width]).ok()?;
            Some(u64::from_le_bytes(word))
        });
        module.imports = imports;
        module.imports_refused = refused;
        module.imports_unnamed = unnamed;
        Ok(module)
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
            let mapped = memory.is_some_and(|memory| memory.find_region(value).is_some());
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
) -> (Vec<ImportSlot>, Option<String>, Vec<String>) {
    let (list, notes) = match listed {
        Ok(listed) => listed,
        Err(error) => return (Vec::new(), Some(error), Vec::new()),
    };
    let unnamed = notes.iter().map(ToString::to_string).collect();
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
                "RVA {rva:#x}+{len:#x} of section `{section}` is not in the memory: read as zero, so nothing in it was found"
            ),
        );
    }
    for sentence in &module.imports_unnamed {
        if stride.tick() {
            return Err(PeRttiError::Cancelled);
        }
        sink.degraded(
            diagnostics::IMPORT_DESCRIPTOR_UNNAMED,
            "import directory",
            "import descriptor",
            format!(
                "no Itanium typeinfo is resolved through this descriptor's imports: {sentence}"
            ),
        );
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
            Module::from_memory(&memory, image.base(), &options, &Checkpoint::never())
                .unwrap()
                .rich_verified,
            "the memory door reads the Rich block where the file door does"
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
        let whole =
            Module::from_memory(&memory, base, &RecoverOptions::new(), &Checkpoint::never())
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
}
