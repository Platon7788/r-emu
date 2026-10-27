//! The mapped image, holding only the bytes it has (task FUZZ-F1).
//!
//! A PE image as the loader maps it is `SizeOfImage` bytes of address space,
//! and most of that is not the file: the tail of every section past its raw
//! data (`.bss`), and whatever the header declares past its last section, is
//! zero fill. Until task FUZZ-F1 `PeImage` held all of it, one flat buffer of
//! `SizeOfImage` bytes. `SizeOfImage` is a number the file *declares*, up to
//! [`MAX_IMAGE_SIZE`](crate::limits::MAX_IMAGE_SIZE) (1 GiB), and a file of
//! 1.5 KB declaring it cost 1 GiB of commit charge on Windows; reading such an
//! image back out of guest memory, or scanning it for RTTI, cost 2 to 3 GiB
//! of physical memory, because the page copy touched every zero page
//! (`benches/image_memory.recorded`).
//!
//! A [`SparseImage`] is that address space with only its **present** bytes
//! stored: the headers, each section's raw data as the loader copies it, and
//! the few bytes a relocation or the `/GS` cookie writes into zero fill.
//! Everything else reads as zero, which is what it is. What it costs is
//! linear in those bytes, whatever `SizeOfImage` says.
//!
//! # How a reader reads it
//!
//! Almost every section of a real image ends in zero fill: its mapped extent
//! is rounded to `SectionAlignment`, its raw data only to the 512-byte
//! sector. So a range the size of a section is, as a rule, **not** one run
//! of stored bytes, and a reader of a whole section reads it in pieces.
//!
//! * **A range of any size, for a scan** — [`chunks`](SparseImage::chunks):
//!   the range in address order as [`Chunk::Held`] (borrowed stored bytes) and
//!   [`Chunk::Zero`] (a length of zero fill). It allocates nothing and a
//!   stretch of zero fill is one piece, so a scan — strings, pointer slots, a
//!   page map — costs what the image holds, whatever the range declares.
//! * **A few bytes at an RVA** — [`read_into`](SparseImage::read_into) a
//!   buffer the caller holds (a pointer, a header, an instruction window),
//!   zeros where nothing is stored; or [`read_u16`](SparseImage::read_u16) /
//!   [`read_u32`](SparseImage::read_u32) / [`read_u64`](SparseImage::read_u64).
//! * **A range as one borrowed slice** — [`slice`](SparseImage::slice): only
//!   when the range lies inside one run of stored bytes, or wholly in zero
//!   fill of at most [`ZERO_CHUNK`] bytes. It is `None` for a range that runs
//!   from a section's raw data into its zero fill (its `.bss` tail, or the
//!   alignment tail every section has) and for one that crosses from one run
//!   into the next (the end of `.text` and the start of `.rdata`): a caller
//!   that must see such a range reads it with `chunks` or `read_into`.
//! * **A bounded range, borrowed when it can be** — [`get`](SparseImage::get),
//!   assembled into a buffer of the range's length otherwise. The caller bounds
//!   the range; a range the file declares is read with `chunks`.
//! * The present bytes of a range — [`runs`](SparseImage::runs) (each run
//!   clipped) and [`stretches`](SparseImage::stretches) (touching runs
//!   joined).
//! * The longest borrowed view at an RVA — [`view_at`](SparseImage::view_at),
//!   what a [`MemoryTrait`](remu64::memory::MemoryTrait) region is built from.
//! * The flat buffer — [`to_flat`](SparseImage::to_flat). It costs
//!   `SizeOfImage` bytes, which is exactly what this type exists not to pay,
//!   so no reader in this crate calls it; it is for a test comparing images,
//!   and for a consumer that has decided it wants to pay.
//!
//! # Room for R3
//!
//! VectRE's request R3 asks for an image loaded without reading the whole
//! file into memory. The runs are private, and every door above hands out
//! borrowed slices, so a run backed by a mapping of the file rather than by
//! an owned buffer is a change inside this type, not another break of its
//! API.

use std::borrow::Cow;
use std::fmt;
use std::ops::{Deref, Range};
use std::sync::Arc;

use crate::byte_source::{ByteSource, Chunk};

/// The most zero bytes one borrowed view of zero fill spans: 64 KiB of
/// static zeros. [`SparseImage::get`] borrows a range wholly in zero fill up
/// to this size; [`SparseImage::view_at`] answers a view of zero fill at
/// most this long, and the next call continues it.
pub const ZERO_CHUNK: usize = 64 * 1024;

static ZEROS: [u8; ZERO_CHUNK] = [0; ZERO_CHUNK];

/// What a run of present bytes is stored in (task FUZZ-F1 fix round 1,
/// addendum 3): a buffer of its own, or a range of one buffer the runs
/// share — the file's bytes, copied once however many sections map them.
///
/// A section table may point any number of sections at one raw range of the
/// file, or at ranges that overlap; the host maps each at its own RVA. A copy
/// per section made what the image held grow with the section count rather
/// than with the file: 65,535 sections over 12 KiB of a 2.6 MB file held
/// 815,583,691 bytes at the load's peak (`fuzz_regressions`). Shared, the
/// file is held once and each section is a range into it. A shared run is
/// never written: a write lands in the image's patches.
#[derive(Clone)]
pub(crate) enum Bytes {
    /// A buffer this run owns and a write changes in place.
    Owned(Vec<u8>),
    /// `len` bytes of `file` from `start`, shared with every other run over
    /// them. Never written.
    Shared {
        file: Arc<Vec<u8>>,
        start: usize,
        len: usize,
    },
}

impl Bytes {
    /// `range` of `file`, shared.
    pub(crate) fn shared(file: &Arc<Vec<u8>>, range: Range<usize>) -> Self {
        debug_assert!(range.start <= range.end && range.end <= file.len());
        Bytes::Shared {
            file: Arc::clone(file),
            start: range.start,
            len: range.len(),
        }
    }

    /// The part of these bytes at `range` (inside them), shared where they
    /// are shared and copied where they are owned.
    fn clip(&self, range: Range<usize>) -> Bytes {
        match self {
            Bytes::Owned(bytes) => Bytes::Owned(bytes[range].to_vec()),
            Bytes::Shared { file, start, .. } => Bytes::Shared {
                file: Arc::clone(file),
                start: start + range.start,
                len: range.len(),
            },
        }
    }
}

impl Deref for Bytes {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        match self {
            Bytes::Owned(bytes) => bytes,
            Bytes::Shared { file, start, len } => &file[*start..*start + *len],
        }
    }
}

/// A run of present bytes: `bytes` at `rva`.
#[derive(Clone)]
struct Extent {
    rva: u32,
    bytes: Bytes,
}

impl Extent {
    fn start(&self) -> usize {
        self.rva as usize
    }
    fn end(&self) -> usize {
        self.rva as usize + self.bytes.len()
    }
}

/// One eight-byte word of the address space as written after the load: a
/// relocation site, a header field the loader rewrote, the `/GS` cookie
/// (task FUZZ-F1 fix round 2, C1). Its eight bytes are the word's, in place
/// of whatever the runs hold there.
///
/// A write that fell in a shared run used to give the eight-byte span it
/// touched a run of its own, splitting the shared run around it: a moved
/// image carries a relocation site every few bytes of its code, and a
/// hostile 1.5 MB file with 516,096 sites over sixteen sections that share
/// one raw range held 92,466,726 bytes in about a million runs
/// (`relocations-over-shared-sections.bin`); `SysWOW64\mshtml.dll` moved went
/// from 18.7 to 54.7 MB. The runs are now never split by a write; the
/// words written are one sorted table, twelve bytes a word, no allocation
/// of their own — what a moved image costs follows its `.reloc`.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Patch {
    /// The word's RVA, a multiple of eight.
    rva: u32,
    bytes: [u8; 8],
}

impl Patch {
    fn start(&self) -> usize {
        self.rva as usize
    }
    fn end(&self) -> usize {
        self.rva as usize + 8
    }
}

/// Room for this many more patches every time the table is built (task
/// FUZZ-F1 fix round 3): the loader's header fixups after the relocation
/// walk — `ImageBase`, the `/GS` cookie — insert a word or two into a table
/// that may hold millions, and a table built full doubled its allocation
/// for the first of them (141 MB at the peak where 109 MB are held).
const PATCH_SLACK: usize = 16;

/// The most bytes [`SparseImage::chunk`] assembles into one owned chunk
/// where patches cut the runs: 64 KiB.
const PATCHED_CHUNK: usize = 64 * 1024;

/// An image's address space with only its present bytes stored — see the
/// [module documentation](self). What [`PeImage::image`](crate::pe_image::PeImage::image)
/// answers since task FUZZ-F1.
///
/// Two images are equal (`==`) when every byte of their address spaces is:
/// the same length, and the same bytes at every RVA, however the present
/// runs happen to be cut.
#[derive(Clone, Default)]
pub struct SparseImage {
    /// The address space's size in bytes: `SizeOfImage`.
    len: usize,
    /// Ascending, disjoint, none empty, each inside `0..len`. Two runs may
    /// touch.
    extents: Vec<Extent>,
    /// The words written since the load, ascending by RVA, one per word.
    /// A patch wins over the runs for its eight bytes; a word past the end
    /// of the address space is not read.
    patches: Vec<Patch>,
}

impl SparseImage {
    /// An address space of `len` bytes, all zero.
    pub fn zeroed(len: usize) -> Self {
        SparseImage {
            len,
            extents: Vec::new(),
            patches: Vec::new(),
        }
    }

    /// `len` bytes of address space holding `pieces`, each `(rva, bytes)`.
    /// Crate-private: the loader's constructor. The pieces must lie inside
    /// `0..len` and not overlap one another — the loader refuses an image
    /// whose sections overlap before it builds this — and an empty piece is
    /// dropped.
    #[cfg(test)]
    pub(crate) fn from_pieces(len: usize, pieces: Vec<(u32, Vec<u8>)>) -> Self {
        Self::from_runs(
            len,
            pieces
                .into_iter()
                .map(|(rva, bytes)| (rva, Bytes::Owned(bytes)))
                .collect(),
        )
    }

    /// [`from_pieces`](Self::from_pieces) over runs that may share one
    /// buffer: the loader's constructor for a file, whose sections are ranges
    /// of the file copied once.
    pub(crate) fn from_runs(len: usize, mut pieces: Vec<(u32, Bytes)>) -> Self {
        pieces.retain(|(_, bytes)| !bytes.is_empty());
        pieces.sort_by_key(|(rva, _)| *rva);
        let extents: Vec<Extent> = pieces
            .into_iter()
            .map(|(rva, bytes)| Extent { rva, bytes })
            .collect();
        debug_assert!(extents.iter().all(|e| e.end() <= len));
        debug_assert!(extents.windows(2).all(|w| w[0].end() <= w[1].start()));
        SparseImage {
            len,
            extents,
            patches: Vec::new(),
        }
    }

    /// The address space's size in bytes — the image's `SizeOfImage`.
    pub fn len(&self) -> usize {
        self.len
    }

    /// Whether the address space is empty (no loaded image is).
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// How many bytes of the address space are present — held rather than
    /// zero fill — whatever its `SizeOfImage`. What they cost can be less:
    /// sections that map one range of the file share one copy of it.
    pub fn bytes_present(&self) -> usize {
        self.runs(0..self.len).map(|(_, bytes)| bytes.len()).sum()
    }

    /// How many runs the image stores: at most one per section and one for
    /// the headers from a file, whatever was written after the load (fix
    /// round 2, C1). For a measurement; no reader needs it.
    pub fn run_count(&self) -> usize {
        self.extents.len()
    }

    /// How many eight-byte words were written after the load — relocation
    /// sites, rewritten header fields, the `/GS` cookie — each stored in
    /// twelve bytes (fix round 2, C1). For a measurement.
    pub fn patch_count(&self) -> usize {
        self.patches.len()
    }

    /// Every piece of present bytes as `(rva, bytes)`, ascending: the runs,
    /// cut where a written word lies, and the written words. Every byte of
    /// the address space no piece covers is zero. Two pieces may touch; a
    /// scan that must see a pattern across the boundary of two asks
    /// [`get`](Self::get) for the bytes around it, or reads
    /// [`stretches`](Self::stretches).
    pub fn extents(&self) -> impl Iterator<Item = (u32, &[u8])> + '_ {
        self.runs(0..self.len)
            .map(|(rva, bytes)| (rva as u32, bytes))
    }

    /// The present bytes inside `range`, as `(rva, bytes)` in address
    /// order: the pieces of [`extents`](Self::extents) clipped to the range.
    /// What is in no piece is zero. A range past the end is clipped to it.
    pub fn runs(&self, range: Range<usize>) -> impl Iterator<Item = (usize, &[u8])> + '_ {
        let end = range.end.min(self.len);
        let mut at = range.start.min(end);
        std::iter::from_fn(move || {
            while at < end {
                match self.piece(at as u64, (end - at) as u64) {
                    Chunk::Held(Cow::Borrowed(bytes)) => {
                        let found = (at, bytes);
                        at += bytes.len();
                        return Some(found);
                    }
                    other => at += other.len().max(1) as usize,
                }
            }
            None
        })
    }

    /// The ranges of `range` the runs hold, `(start, end)` ascending: the
    /// bytes the image was given (a file's raw data, a dump's captured
    /// pages), without the words written since the load. A word written over
    /// zero fill (a moved image's relocation patch there) is not one of
    /// them; a word written over a run is the run's. Crate-private: x86
    /// discovery's backed executable bytes (task X86-RECALL C1).
    pub(crate) fn held_ranges(
        &self,
        range: Range<usize>,
    ) -> impl Iterator<Item = (usize, usize)> + '_ {
        let end = range.end.min(self.len);
        let start = range.start.min(end);
        self.extents[self.first_ending_after(start)..]
            .iter()
            .take_while(move |e| e.start() < end)
            .map(move |e| (e.start().max(start), e.end().min(end)))
    }

    /// The present bytes inside `range` as stretches, `(rva, bytes)` in
    /// address order: [`runs`](Self::runs) with pieces that touch joined, so
    /// that between two stretches there is always zero fill — a pattern with
    /// no zero byte in it lies inside one stretch or nowhere. A stretch of one
    /// piece is borrowed; joining copies, and what it copies is bytes present
    /// (on a moved image, the code a relocation site cuts: one section at a
    /// time for the callers here).
    pub fn stretches(&self, range: Range<usize>) -> Vec<(usize, Cow<'_, [u8]>)> {
        let mut out: Vec<(usize, Cow<'_, [u8]>)> = Vec::new();
        for (rva, bytes) in self.runs(range) {
            match out.last_mut() {
                Some((start, joined)) if *start + joined.len() == rva => {
                    joined.to_mut().extend_from_slice(bytes);
                }
                _ => out.push((rva, Cow::Borrowed(bytes))),
            }
        }
        out
    }

    /// The longest borrowed view that begins at `rva`: the rest of the piece
    /// of present bytes holding it (a run up to the next written word, or a
    /// written word), or — in zero fill — zeros up to the next piece, the end
    /// of the address space or [`ZERO_CHUNK`] bytes, whichever is first.
    /// `None` at or past the end. Asked again at `rva + len`, it continues,
    /// so a walk of these views reads the whole address space without
    /// allocating.
    pub fn view_at(&self, rva: usize) -> Option<&[u8]> {
        if rva >= self.len {
            return None;
        }
        match self.piece(rva as u64, u64::MAX) {
            Chunk::Held(Cow::Borrowed(bytes)) => Some(bytes),
            other => Some(&ZEROS[..(other.len() as usize).min(ZERO_CHUNK)]),
        }
    }

    /// Whether `rva` is in a piece of present bytes, and where that piece —
    /// or the zero fill `rva` lies in — ends: `(true, end of the piece)` or
    /// `(false, start of the next piece or the end of the address space)`.
    /// `None` at or past the end.
    pub fn stretch_at(&self, rva: usize) -> Option<(bool, usize)> {
        if rva >= self.len {
            return None;
        }
        Some(match self.piece(rva as u64, u64::MAX) {
            Chunk::Held(bytes) => (true, rva + bytes.len()),
            other => (false, rva + other.len() as usize),
        })
    }

    /// Copy the `into.len()` bytes at `rva` into `into` — zero where nothing
    /// is stored, the written words over the runs. `false`, and `into`
    /// untouched, when the range runs past the end of the address space.
    /// [`ByteSource::read_into`] is the public door. One search, then a walk
    /// of the runs and the words in the range.
    pub(crate) fn copy_into(&self, rva: usize, into: &mut [u8]) -> bool {
        let Some(end) = rva.checked_add(into.len()).filter(|&end| end <= self.len) else {
            return false;
        };
        into.fill(0);
        for e in self.extents[self.first_ending_after(rva)..]
            .iter()
            .take_while(|e| e.start() < end)
        {
            let (from, to) = (e.start().max(rva), e.end().min(end));
            into[from - rva..to - rva].copy_from_slice(&e.bytes[from - e.start()..to - e.start()]);
        }
        for p in self.patches[self.first_patch_ending_after(rva)..]
            .iter()
            .take_while(|p| p.start() < end)
        {
            let (from, to) = (p.start().max(rva), p.end().min(end));
            into[from - rva..to - rva].copy_from_slice(&p.bytes[from - p.start()..to - p.start()]);
        }
        true
    }

    /// The bytes of `range`: borrowed when it lies inside one piece of
    /// present bytes, or wholly in zero fill and at most [`ZERO_CHUNK`] bytes
    /// long; assembled into a buffer of `range.len()` bytes otherwise. `None`
    /// when the range runs past the end of the address space (or is
    /// reversed).
    ///
    /// **The caller bounds the range.** A range whose length comes from the
    /// file — a directory's declared size, a table's declared count — is
    /// read through [`runs`](Self::runs) or in pieces, never here: assembled,
    /// it would cost what the file declares.
    pub fn get(&self, range: Range<usize>) -> Option<Cow<'_, [u8]>> {
        if range.start > range.end || range.end > self.len {
            return None;
        }
        if let Some(slice) = self.lend(range.clone()) {
            return Some(Cow::Borrowed(slice));
        }
        let mut bytes = vec![0u8; range.len()];
        self.copy_into(range.start, &mut bytes);
        Some(Cow::Owned(bytes))
    }

    /// The bytes of `range` borrowed, when one piece of stored bytes holds
    /// them all, or they lie wholly in zero fill and are at most
    /// [`ZERO_CHUNK`] long (or the range is empty). [`ByteSource::slice`] is
    /// the public door, and says why when it cannot.
    pub(crate) fn lend(&self, range: Range<usize>) -> Option<&[u8]> {
        if range.start > range.end || range.end > self.len {
            return None;
        }
        if range.is_empty() {
            return Some(&[]);
        }
        let chunk = self.view_at(range.start)?;
        chunk.get(..range.len())
    }

    /// The first byte of `range` a written word holds, if any: where a
    /// borrowed slice of the range has to stop (fix round 2, C1).
    pub(crate) fn first_patched(&self, range: Range<usize>) -> Option<usize> {
        let p = self
            .patches
            .get(self.first_patch_ending_after(range.start))?;
        (p.start() < range.end).then(|| p.start().max(range.start))
    }

    /// The `N` bytes at `rva`, or `None` past the end.
    pub fn read_array<const N: usize>(&self, rva: usize) -> Option<[u8; N]> {
        let mut bytes = [0u8; N];
        self.copy_into(rva, &mut bytes).then_some(bytes)
    }

    /// The little-endian `u16` at `rva`, or `None` past the end.
    pub fn read_u16(&self, rva: usize) -> Option<u16> {
        self.read_array(rva).map(u16::from_le_bytes)
    }

    /// The little-endian `u32` at `rva`, or `None` past the end.
    pub fn read_u32(&self, rva: usize) -> Option<u32> {
        self.read_array(rva).map(u32::from_le_bytes)
    }

    /// The little-endian `u64` at `rva`, or `None` past the end.
    pub fn read_u64(&self, rva: usize) -> Option<u64> {
        self.read_array(rva).map(u64::from_le_bytes)
    }

    /// The whole address space as one buffer of [`len`](Self::len) bytes.
    ///
    /// **This costs `SizeOfImage`**, which a file declares: the cost this
    /// type exists to avoid. No reader in `rdex` calls it. It is here for a
    /// test that compares two images byte for byte, and for a consumer that
    /// has a flat buffer to fill and has decided to pay for it.
    pub fn to_flat(&self) -> Vec<u8> {
        let mut flat = vec![0u8; self.len];
        self.copy_into(0, &mut flat);
        flat
    }

    /// Write `bytes` at `rva`. A word that is written already is written
    /// again; a word a run of its own buffer holds whole is written in
    /// place; any other word — in a shared run, in zero fill, across the
    /// edge of a run — becomes a patch (fix round 2, C1), inserted in its
    /// place: a write that makes many patches is [`patch_words`](Self::patch_words)
    /// first. `false`, and nothing written, when the range runs past the end
    /// of the address space. Crate-private: the loader's relocations, its
    /// header rewrites, and `PeProcess`'s `/GS` cookie.
    pub(crate) fn write(&mut self, rva: usize, bytes: &[u8]) -> bool {
        let Some(end) = rva.checked_add(bytes.len()).filter(|&end| end <= self.len) else {
            return false;
        };
        let mut at = rva;
        while at < end {
            let word = at & !7;
            let stop = (word + 8).min(end);
            let part = &bytes[at - rva..stop - rva];
            match self.patches.binary_search_by_key(&(word as u32), |p| p.rva) {
                Ok(i) => self.patches[i].bytes[at - word..stop - word].copy_from_slice(part),
                Err(i) => {
                    if let Some(e) = self.owned_holding(word..(word + 8).min(self.len)) {
                        let from = at - e.start();
                        let Bytes::Owned(owned) = &mut e.bytes else {
                            unreachable!("owned_holding answers an owned run");
                        };
                        owned[from..from + part.len()].copy_from_slice(part);
                    } else {
                        let mut patch = Patch {
                            rva: word as u32,
                            bytes: self.word_at(word),
                        };
                        // A write that changes nothing stores nothing (fix
                        // round 3, M2): the loader zeroes raw pointers that
                        // are zero already, and a word stored for it made an
                        // unmoved image's headers a relocation gap.
                        if patch.bytes[at - word..stop - word] != *part {
                            patch.bytes[at - word..stop - word].copy_from_slice(part);
                            self.patches.insert(i, patch);
                        }
                    }
                }
            }
            at = stop;
        }
        true
    }

    /// Make patches of the words at `words` (RVAs, any order) that a run of
    /// its own buffer does not hold whole and that are not patches yet, each
    /// holding what the image reads there, in one pass: the relocation walk
    /// patches every site it will write before it writes any, so a table of
    /// many sites costs one merge of the patch table, not one insertion per
    /// site. Twelve bytes a word, and a site is two bytes of `.reloc`.
    ///
    /// The words are collected straight into the patches — no list of
    /// words beside them — and the patches are filled from the runs in one
    /// walk of both, sorted, rather than a search per word (fix round 3,
    /// IMP-1 and IMP-4b: a site cost about 34 bytes at the moved load's
    /// peak, and a search per word was most of its CPU).
    #[cfg(test)]
    pub(crate) fn patch_words(&mut self, words: impl IntoIterator<Item = u32>) {
        self.patch_words_by(0, |push| {
            for word in words {
                push(word);
            }
        });
    }

    /// Write every `(rva, bytes)` of `writes` (each inside the address space)
    /// as [`write`](Self::write) does, the words the writes that change
    /// something touch patched first in one merge (task FUZZ-F1 fix round 3):
    /// the loader's fixups of a section table — a raw pointer zeroed for
    /// each of up to 65,535 empty sections — are one merge, not an insertion
    /// into the patch table each.
    ///
    /// **The writes must not overlap** (fix round 4): which of them change
    /// something is decided against the image before any is made, so of two
    /// writes over one byte, a second that restores what the first replaced
    /// would be judged a no-op and dropped. Every caller writes distinct
    /// fields; a debug build checks it.
    pub(crate) fn write_all(&mut self, writes: &[(usize, Vec<u8>)]) {
        debug_assert!(
            {
                let mut spans: Vec<(usize, usize)> = writes
                    .iter()
                    .map(|(rva, bytes)| (*rva, rva + bytes.len()))
                    .collect();
                spans.sort_unstable();
                spans.windows(2).all(|pair| pair[0].1 <= pair[1].0)
            },
            "SparseImage::write_all: two writes overlap"
        );
        let changing: Vec<&(usize, Vec<u8>)> = writes
            .iter()
            .filter(|(rva, bytes)| {
                let mut now = vec![0u8; bytes.len()];
                self.copy_into(*rva, &mut now) && now != *bytes
            })
            .collect();
        self.patch_words_by(changing.len() * 2, |push| {
            for (rva, bytes) in &changing {
                let (first, last) = (*rva & !7, (*rva + bytes.len().max(1) - 1) & !7);
                for word in (first..=last).step_by(8) {
                    push(word as u32);
                }
            }
        });
        for (rva, bytes) in changing {
            self.write(*rva, bytes);
        }
    }

    /// [`patch_words`](Self::patch_words) over the words `each` pushes, with
    /// room for `capacity` of them made first — the relocation walk's
    /// sites, already decoded and capped at half the file — so the table is one allocation of its size,
    /// filled by plain loops (fix round 3, IMP-4b: an iterator adaptor per
    /// site was two thirds of the moved load's CPU in the replay's build).
    pub(crate) fn patch_words_by(
        &mut self,
        capacity: usize,
        each: impl FnOnce(&mut dyn FnMut(u32)),
    ) {
        let len = self.len;
        let mut fresh: Vec<Patch> = Vec::with_capacity(capacity + PATCH_SLACK);
        each(&mut |word: u32| {
            let rva = word & !7;
            if (rva as usize) < len {
                fresh.push(Patch { rva, bytes: [0; 8] });
            }
        });
        fresh.sort_unstable_by_key(|p| p.rva);
        fresh.dedup_by_key(|p| p.rva);
        // A word already a patch, or held whole by a run of its own buffer,
        // is written where it is; each check is skipped when nothing could
        // make it true (a file's load: no patch yet, every run shared).
        let any_patch = !self.patches.is_empty();
        let any_owned = self
            .extents
            .iter()
            .any(|e| matches!(e.bytes, Bytes::Owned(_)));
        if any_patch || any_owned {
            fresh.retain(|p| {
                !(any_patch && self.patches.binary_search_by_key(&p.rva, |q| q.rva).is_ok())
                    && !(any_owned && self.owned_holds(p.start()..p.end().min(len)))
            });
        }
        if fresh.is_empty() {
            return;
        }
        // One walk of the runs and the words, both ascending: a word no
        // existing patch holds reads what the runs hold.
        let mut e = 0;
        for p in &mut fresh {
            let (start, end) = (p.start(), p.end().min(len));
            while self.extents.get(e).is_some_and(|x| x.end() <= start) {
                e += 1;
            }
            let mut k = e;
            while let Some(x) = self.extents.get(k).filter(|x| x.start() < end) {
                let (from, to) = (x.start().max(start), x.end().min(end));
                p.bytes[from - start..to - start]
                    .copy_from_slice(&x.bytes[from - x.start()..to - x.start()]);
                k += 1;
            }
        }
        if self.patches.is_empty() {
            self.patches = fresh;
            return;
        }
        let old = std::mem::take(&mut self.patches);
        let mut merged = Vec::with_capacity(old.len() + fresh.len() + PATCH_SLACK);
        let (mut a, mut b) = (old.into_iter().peekable(), fresh.into_iter().peekable());
        loop {
            let next = match (a.peek(), b.peek()) {
                (Some(x), Some(y)) if x.rva < y.rva => a.next(),
                (Some(_), Some(_)) => b.next(),
                (Some(_), None) => a.next(),
                (None, Some(_)) => b.next(),
                (None, None) => break,
            };
            merged.extend(next);
        }
        self.patches = merged;
    }

    /// [`patch_words`](Self::patch_words) over every word of `spans`
    /// (`(start, end)` ranges inside the address space).
    #[cfg(test)]
    pub(crate) fn cover(&mut self, spans: impl IntoIterator<Item = (usize, usize)>) {
        let len = self.len;
        let words: Vec<u32> = spans
            .into_iter()
            .filter(|&(start, end)| start < end && end <= len)
            .flat_map(|(start, end)| (start & !7..end).step_by(8).map(|word| word as u32))
            .collect();
        self.patch_words(words);
    }

    /// The eight bytes at `word`, zero past the end.
    fn word_at(&self, word: usize) -> [u8; 8] {
        let mut bytes = [0u8; 8];
        let n = self.len.saturating_sub(word).min(8);
        self.copy_into(word, &mut bytes[..n]);
        bytes
    }

    /// The run of its own buffer that holds `range` whole, if one does.
    fn owned_holding(&mut self, range: Range<usize>) -> Option<&mut Extent> {
        let index = self.first_ending_after(range.start);
        self.extents.get_mut(index).filter(|e| {
            e.start() <= range.start && range.end <= e.end() && matches!(e.bytes, Bytes::Owned(_))
        })
    }

    /// Whether a run of its own buffer holds `range` whole.
    fn owned_holds(&self, range: Range<usize>) -> bool {
        let index = self.first_ending_after(range.start);
        self.extents.get(index).is_some_and(|e| {
            e.start() <= range.start && range.end <= e.end() && matches!(e.bytes, Bytes::Owned(_))
        })
    }

    /// Stop storing every whole `page` (aligned to `page`) inside `range`
    /// that a run of its own buffer holds and that holds only zeros: it reads
    /// the same as the zero fill it becomes. What `from_mapped_memory` kept
    /// of its parsed span only so that the span stayed one run (task
    /// FUZZ-F1 fix round 1, M9). One rebuild of the run list.
    pub(crate) fn forget_zero_pages(&mut self, range: Range<usize>, page: usize) {
        let end = range.end.min(self.len);
        let start = range.start.next_multiple_of(page);
        if start >= end {
            return;
        }
        let first = self.first_ending_after(start);
        let touched = self.extents[first..]
            .iter()
            .take_while(|e| e.start() < end)
            .any(|e| matches!(e.bytes, Bytes::Owned(_)));
        if !touched {
            return;
        }
        let old = std::mem::take(&mut self.extents);
        let mut extents = Vec::with_capacity(old.len());
        for e in old {
            let (from, to) = (e.start(), e.end());
            let Bytes::Owned(bytes) = &e.bytes else {
                extents.push(e);
                continue;
            };
            if to <= start || from >= end {
                extents.push(e);
                continue;
            }
            // Keep every stretch of this run that is not a whole zero page
            // of the range.
            let mut kept_from = from;
            let mut at = from.max(start).next_multiple_of(page);
            while at + page <= to.min(end) {
                let zero = bytes[at - from..at - from + page].iter().all(|&b| b == 0);
                if zero {
                    if at > kept_from {
                        extents.push(Extent {
                            rva: kept_from as u32,
                            bytes: Bytes::Owned(bytes[kept_from - from..at - from].to_vec()),
                        });
                    }
                    kept_from = at + page;
                }
                at += page;
            }
            if kept_from == from {
                extents.push(e);
            } else if kept_from < to {
                extents.push(Extent {
                    rva: kept_from as u32,
                    bytes: Bytes::Owned(bytes[kept_from - from..].to_vec()),
                });
            }
        }
        self.extents = extents;
    }

    /// Whether `range` lies inside one run with a buffer of its own — a
    /// write of it stores in place.
    #[cfg(test)]
    pub(crate) fn holds(&self, range: Range<usize>) -> bool {
        self.owned_holds(range)
    }

    /// The runs and written words of `range` as pieces another image can be
    /// built from (`(rva, bytes)`, disjoint, ascending): a shared run's part
    /// is shared again, an owned run's part and a written word are copied
    /// (fix round 2, I3 — a module read back out of memory is loaded without
    /// a copy of the pages it shares).
    pub(crate) fn share_range(&self, range: Range<usize>) -> Vec<(usize, Bytes)> {
        let end = range.end.min(self.len);
        let start = range.start.min(end);
        let mut out = Vec::new();
        let mut at = start;
        let mut e = self.first_ending_after(start);
        while at < end {
            // The next written word at or after `at`, if inside the range.
            let patch = self
                .patches
                .get(self.first_patch_ending_after(at))
                .filter(|p| p.start() < end)
                .copied();
            if let Some(p) = patch
                && p.start() <= at
            {
                let to = p.end().min(end);
                out.push((
                    at,
                    Bytes::Owned(p.bytes[at - p.start()..to - p.start()].to_vec()),
                ));
                at = to;
                continue;
            }
            let limit = patch.map_or(end, |p| p.start());
            while self.extents.get(e).is_some_and(|x| x.end() <= at) {
                e += 1;
            }
            match self.extents.get(e) {
                Some(x) if x.start() <= at => {
                    let to = x.end().min(limit);
                    out.push((at, x.bytes.clip(at - x.start()..to - x.start())));
                    at = to;
                }
                next => at = next.map_or(limit, |x| x.start().min(limit)),
            }
        }
        out
    }

    /// The index of the first run that ends after `rva` — the run holding
    /// `rva`, or the first one above it.
    fn first_ending_after(&self, rva: usize) -> usize {
        self.extents.partition_point(|e| e.end() <= rva)
    }

    /// The index of the first written word that ends after `rva`.
    fn first_patch_ending_after(&self, rva: usize) -> usize {
        self.patches.partition_point(|p| p.end() <= rva)
    }

    /// Where the present bytes that begin at `rva` stop, at most `limit`:
    /// the first byte from `rva` on that is zero fill and not written.
    fn held_end(&self, rva: usize, limit: usize) -> usize {
        let mut at = rva;
        let mut e = self.first_ending_after(at);
        let mut p = self.first_patch_ending_after(at);
        while at < limit {
            while self.extents.get(e).is_some_and(|x| x.end() <= at) {
                e += 1;
            }
            while self.patches.get(p).is_some_and(|x| x.end() <= at) {
                p += 1;
            }
            if let Some(x) = self.extents.get(e)
                && x.start() <= at
            {
                at = x.end();
                continue;
            }
            if let Some(x) = self.patches.get(p)
                && x.start() <= at
            {
                at = x.end();
                continue;
            }
            return at;
        }
        limit
    }
}

/// The relocation walk's view of an image (task FUZZ-F1 fix round 3,
/// IMP-4b): its reads and writes of a site find the site's patch from the
/// last one they found — the walk goes up the image block by block — and
/// search only when that misses.
pub(crate) struct Writer<'a> {
    image: &'a mut SparseImage,
    hint: std::cell::Cell<usize>,
}

impl<'a> Writer<'a> {
    pub(crate) fn new(image: &'a mut SparseImage) -> Self {
        Writer {
            image,
            hint: std::cell::Cell::new(0),
        }
    }

    pub(crate) fn len(&self) -> usize {
        self.image.len
    }

    /// The index of the patch of `word`, if there is one.
    fn find(&self, word: usize) -> Option<usize> {
        let patches = &self.image.patches;
        let hint = self.hint.get();
        let found = [hint, hint + 1]
            .into_iter()
            .find(|&i| patches.get(i).is_some_and(|p| p.start() == word))
            .or_else(|| patches.binary_search_by_key(&(word as u32), |p| p.rva).ok());
        if let Some(i) = found {
            self.hint.set(i);
        }
        found
    }

    /// The `into.len()` bytes at `at`, inside the image.
    pub(crate) fn read(&self, at: usize, into: &mut [u8]) {
        let end = at + into.len();
        let mut from = at;
        while from < end {
            let word = from & !7;
            let stop = (word + 8).min(end);
            let part = &mut into[from - at..stop - at];
            match self.find(word) {
                Some(i) => {
                    part.copy_from_slice(&self.image.patches[i].bytes[from - word..stop - word])
                }
                None => {
                    self.image.copy_into(from, part);
                }
            }
            from = stop;
        }
    }

    /// Write `bytes` at `at`, inside the image.
    pub(crate) fn write(&mut self, at: usize, bytes: &[u8]) {
        let end = at + bytes.len();
        let mut from = at;
        while from < end {
            let word = from & !7;
            let stop = (word + 8).min(end);
            let part = &bytes[from - at..stop - at];
            match self.find(word) {
                Some(i) => {
                    self.image.patches[i].bytes[from - word..stop - word].copy_from_slice(part)
                }
                None => {
                    self.image.write(from, part);
                }
            }
            from = stop;
        }
    }
}

/// A sparse image read as what it stores: [`SparseImage::chunk`] as a
/// [`ByteSource`], for `==` and for this crate's tests. Not public: what is
/// not stored is not always zero fill to a reader of the image — the space
/// no section claims is unmapped — and [`PeImage`](crate::pe_image::PeImage)
/// is the source that knows which.
pub(crate) struct Stored<'a>(pub(crate) &'a SparseImage);

impl ByteSource for Stored<'_> {
    fn byte_len(&self) -> u64 {
        self.0.len as u64
    }

    fn chunk_at(&self, at: u64, max: u64) -> Chunk<'_> {
        self.0.chunk(at, max)
    }

    fn slice(&self, at: u64, len: u64) -> Result<&[u8], crate::byte_source::SliceGap> {
        self.0.slice_unpatched(self, at, len)
    }
}

impl SparseImage {
    /// The piece of storage at `at`, at most `max` bytes, borrowed: a
    /// written word (from `at` to its end), a run up to the next written
    /// word, or what is not stored up to the next run or word (or the end),
    /// as one [`Chunk::Zero`].
    pub(crate) fn piece(&self, at: u64, max: u64) -> Chunk<'_> {
        let len = self.len as u64;
        let max = max.min(len.saturating_sub(at)).max(1);
        let Ok(rva) = usize::try_from(at) else {
            return Chunk::Zero(max);
        };
        let next_patch = self.patches.get(self.first_patch_ending_after(rva));
        if let Some(p) = next_patch
            && p.start() <= rva
        {
            let from = rva - p.start();
            let n = (8 - from).min(self.len - rva).min(max as usize);
            return Chunk::Held(Cow::Borrowed(&p.bytes[from..from + n]));
        }
        let max = next_patch.map_or(max, |p| max.min((p.start() - rva) as u64));
        let index = self.first_ending_after(rva);
        match self.extents.get(index) {
            Some(e) if e.start() <= rva => {
                let from = rva - e.start();
                let n = (e.bytes.len() - from).min(max as usize);
                Chunk::Held(Cow::Borrowed(&e.bytes[from..from + n]))
            }
            next => {
                let stop = next.map_or(len, |e| e.start() as u64);
                Chunk::Zero(stop.saturating_sub(at).clamp(1, max))
            }
        }
    }

    /// The chunk a reader of the image gets at `at`, at most `max` bytes:
    /// [`piece`](Self::piece), except where written words cut the runs —
    /// there the present bytes from `at` on, up to [`PATCHED_CHUNK`], are
    /// copied into one owned chunk with the words in place (fix round 2,
    /// C1). A moved `.text` is cut every few bytes; one chunk per piece was
    /// a chunk per relocation site for a scanner.
    pub(crate) fn chunk(&self, at: u64, max: u64) -> Chunk<'_> {
        let piece = self.piece(at, max);
        let Chunk::Held(Cow::Borrowed(bytes)) = &piece else {
            return piece;
        };
        let rva = at as usize;
        let max = max.min((self.len - rva) as u64) as usize;
        let stop = rva + bytes.len();
        if bytes.len() >= max {
            return piece;
        }
        let p = self.patches.get(self.first_patch_ending_after(rva));
        let cut_by_patch = p.is_some_and(|p| p.start() <= rva || p.start() == stop);
        if !cut_by_patch {
            return piece;
        }
        let end = self.held_end(rva, rva + max.min(PATCHED_CHUNK));
        if end <= stop {
            return piece;
        }
        let mut copy = vec![0u8; end - rva];
        self.copy_into(rva, &mut copy);
        Chunk::Held(Cow::Owned(copy))
    }

    /// [`ByteSource::slice`] over `source`, a view of this image, with the
    /// written words in the way: a range that holds one is a gap at its
    /// first byte, [`GapKind::Relocated`](crate::byte_source::GapKind::Relocated),
    /// after whatever gap the bytes before it have (fix round 2, C1).
    pub(crate) fn slice_unpatched<'s, S: ByteSource + ?Sized>(
        &self,
        source: &'s S,
        at: u64,
        len: u64,
    ) -> Result<&'s [u8], crate::byte_source::SliceGap> {
        use crate::byte_source::{GapKind, SliceGap, slice_by_chunks};
        let start = usize::try_from(at).unwrap_or(usize::MAX);
        let end = usize::try_from(at.saturating_add(len)).unwrap_or(usize::MAX);
        let Some(first) = self.first_patched(start..end.min(self.len)) else {
            return slice_by_chunks(source, at, len);
        };
        if first > start {
            slice_by_chunks(source, at, (first - start) as u64)?;
        }
        Err(SliceGap {
            at: first as u64,
            kind: GapKind::Relocated,
        })
    }
}

impl PartialEq for SparseImage {
    /// Over the address space, walked as [`Chunk`]s on both sides: two
    /// stretches of zero fill are equal by their lengths, and only stored
    /// bytes are compared — what `==` costs follows the bytes stored, not
    /// `SizeOfImage`.
    fn eq(&self, other: &Self) -> bool {
        if self.len != other.len {
            return false;
        }
        let (this, that) = (Stored(self), Stored(other));
        let mut a = this.chunks(0, self.len as u64);
        let mut b = that.chunks(0, other.len as u64);
        let (mut x, mut y) = (a.next(), b.next());
        loop {
            let (Some(p), Some(q)) = (&x, &y) else {
                return x.is_none() && y.is_none();
            };
            let take = p.len().min(q.len());
            let equal = match (p, q) {
                (Chunk::Held(p), Chunk::Held(q)) => p[..take as usize] == q[..take as usize],
                (Chunk::Held(p), _) | (_, Chunk::Held(p)) => {
                    p[..take as usize].iter().all(|&byte| byte == 0)
                }
                _ => true,
            };
            if !equal {
                return false;
            }
            x = rest_of(x.take().expect("a piece"), take).or_else(|| a.next());
            y = rest_of(y.take().expect("a piece"), take).or_else(|| b.next());
        }
    }
}

/// What is left of `chunk` after its first `take` bytes, if anything.
fn rest_of(chunk: Chunk<'_>, take: u64) -> Option<Chunk<'_>> {
    match chunk {
        Chunk::Held(Cow::Borrowed(bytes)) if bytes.len() as u64 > take => {
            Some(Chunk::Held(Cow::Borrowed(&bytes[take as usize..])))
        }
        Chunk::Held(Cow::Owned(bytes)) if bytes.len() as u64 > take => {
            Some(Chunk::Held(Cow::Owned(bytes[take as usize..].to_vec())))
        }
        Chunk::Zero(len) if len > take => Some(Chunk::Zero(len - take)),
        _ => None,
    }
}

impl Eq for SparseImage {}

impl fmt::Debug for SparseImage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SparseImage")
            .field("len", &format_args!("{:#x}", self.len))
            .field(
                "bytes_present",
                &format_args!("{:#x}", self.bytes_present()),
            )
            .field(
                "runs",
                &self
                    .extents
                    .iter()
                    .map(|e| (e.start(), e.end()))
                    .map(|(s, e)| format!("{s:#x}..{e:#x}"))
                    .collect::<Vec<_>>(),
            )
            .field("patches", &self.patches.len())
            .finish()
    }
}

/// A section's claim on the file, as the section table a memory holds says
/// it: `raw_len` bytes at RVA `rva` are the file's bytes at `file`.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Claim {
    pub(crate) rva: u32,
    pub(crate) raw_len: u32,
    pub(crate) file: u32,
}

/// The pages of a module read out of a memory, each byte of the file its
/// sections claim held once (task FUZZ-F1 fix round 3, IMP-2; the
/// controller's ruling): the reader of a module — the image read back out of
/// a memory, type recovery over one — pushes the pages it reads in address
/// order, and a page a section claims is the file's bytes at the section's
/// raw pointer.
///
/// # Why claims, and what is verified
///
/// Sections may map one raw range of the file any number of times, or
/// ranges that overlap; the memory then holds the same bytes once per
/// section. Fix round 2 recognised a page by its bytes, one run per page
/// recognised: 4,000 sections over one page repeated held a run per mapped
/// page, 29.4 MB for a file of 423 KB. Here the section table the memory
/// holds says which file bytes each page claims to be, and the reader keeps
/// a map of the file bytes held so far (`mirror`): a claimed page whose file
/// bytes are held already is compared with them, byte for byte — a memory
/// can say anything, and a page is shared only when it holds exactly what
/// its claim says — and is a range of them when it does. A page that holds
/// other bytes (a section the process wrote to, or a table that lies) is
/// copied, as are the bytes a claim names that nothing holds yet, which
/// the map then holds. So:
///
/// * an honest image costs its distinct file bytes, in a run or two a
///   section, whatever the aliasing;
/// * a memory whose pages do not match their claims costs the pages it
///   holds, copied — what that memory really holds, never more.
///
/// A claimed page whose file range already lies in the mirror as more than
/// two pieces — the gaps between small claims, then a claim that spans them
/// — is coalesced into one piece before it is shared. Without that, each
/// later claim of the same range is a run per piece, and the run count grows
/// as twice the pieces times the claims (task FUZZ-F1, the mirror follow-up).
/// A page that does not match what the mirror holds is copied whole, one run,
/// and is not written into the mirror.
#[derive(Default)]
pub(crate) struct PageReader {
    /// The claims, ascending by RVA.
    claims: Vec<Claim>,
    /// The finished buffers; the one being filled is `open`, whose index is
    /// `buffers.len()`.
    buffers: Vec<Arc<Vec<u8>>>,
    open: Vec<u8>,
    /// The runs, ascending by RVA and disjoint: `(rva, buffer, start, len)`.
    runs: Vec<(u32, usize, usize, usize)>,
    /// The file bytes held, by file offset: `start -> (len, buffer, at)`,
    /// disjoint.
    mirror: std::collections::BTreeMap<u32, (u32, usize, usize)>,
    /// The mirror entry the last owned bytes extended, for the next.
    last_entry: Option<u32>,
}

/// The longest buffer [`PageReader`] fills before it starts another: 8 MiB,
/// the most one reallocation copies (task FUZZ-F1).
const RUN_LIMIT: usize = 8 << 20;

impl PageReader {
    /// A reader for a module whose sections claim `claims`.
    pub(crate) fn new(mut claims: Vec<Claim>) -> Self {
        claims.retain(|c| c.raw_len > 0);
        claims.sort_unstable_by_key(|c| c.rva);
        PageReader {
            claims,
            ..PageReader::default()
        }
    }

    /// Hold `bytes`, read at `rva`, after everything pushed before it.
    pub(crate) fn push(&mut self, rva: u32, bytes: &[u8]) {
        let mut at = 0usize;
        while at < bytes.len() {
            let here = rva + at as u32;
            let left = bytes.len() - at;
            match self.claim_at(here) {
                Some((file, claimed)) => {
                    let n = left.min(claimed as usize);
                    self.claimed(here, file, &bytes[at..at + n]);
                    at += n;
                }
                None => {
                    let next = self.next_claim_after(here).map_or(u32::MAX, |c| c.rva);
                    let n = left.min((next - here) as usize);
                    self.own(here, &bytes[at..at + n], None);
                    at += n;
                }
            }
        }
    }

    /// The file offset `rva` claims and how many bytes on the claim runs,
    /// if a claim holds it. Where claims overlap (a table that lies) the
    /// last one starting at or below `rva` is taken.
    fn claim_at(&self, rva: u32) -> Option<(u32, u32)> {
        let index = self
            .claims
            .partition_point(|c| c.rva <= rva)
            .checked_sub(1)?;
        let c = self.claims[index];
        let into = rva - c.rva;
        (into < c.raw_len).then(|| (c.file.saturating_add(into), c.raw_len - into))
    }

    fn next_claim_after(&self, rva: u32) -> Option<&Claim> {
        self.claims
            .get(self.claims.partition_point(|c| c.rva <= rva))
    }

    /// Mirror entries from the one holding `file`, or the next, in order.
    fn mirror_from(&self, file: u32) -> impl Iterator<Item = (u32, u32, usize, usize)> + '_ {
        let start_key = self
            .mirror
            .range(..=file)
            .next_back()
            .filter(|&(&start, &(len, _, _))| u64::from(start) + u64::from(len) > u64::from(file))
            .map(|(&start, _)| start);
        let range = match start_key {
            Some(key) => self.mirror.range(key..),
            None => self.mirror.range(file..),
        };
        range.map(|(&start, &(len, buffer, at))| (start, len, buffer, at))
    }

    /// How many mirror pieces and gaps `[file, file + len)` spans.
    fn span_pieces(&self, file: u32, len: usize) -> usize {
        if len == 0 {
            return 0;
        }
        let end = u64::from(file) + len as u64;
        let mut pieces = 0usize;
        let mut cursor = u64::from(file);
        for (start, elen, _, _) in self.mirror_from(file) {
            let s = u64::from(start);
            let e = s + u64::from(elen);
            if e <= cursor {
                continue;
            }
            if s > cursor {
                pieces += 1;
                cursor = s.min(end);
                if cursor >= end {
                    return pieces;
                }
            }
            pieces += 1;
            cursor = e.min(end);
            if cursor >= end {
                return pieces;
            }
        }
        if cursor < end {
            pieces += 1;
        }
        pieces
    }

    /// Whether every byte of `seg` the mirror already holds equals `seg`.
    /// A gap the mirror does not hold agrees: this claim's bytes fill it.
    fn agrees(&self, file: u32, seg: &[u8]) -> bool {
        let base = u64::from(file);
        let end = base + seg.len() as u64;
        for (start, len, buffer, at) in self.mirror_from(file) {
            let s = u64::from(start);
            let e = s + u64::from(len);
            if e <= base {
                continue;
            }
            if s >= end {
                break;
            }
            let from = s.max(base);
            let to = e.min(end);
            let seg_off = (from - base) as usize;
            let buf_off = at + (from - s) as usize;
            let n = (to - from) as usize;
            if self.buffer(buffer)[buf_off..buf_off + n] != seg[seg_off..seg_off + n] {
                return false;
            }
        }
        true
    }

    /// Drop the mirror's cover of `[file, file + len)`, splitting an entry
    /// that runs past either end so the bytes outside the range stay.
    fn forget_mirror(&mut self, file: u32, len: usize) {
        let start = u64::from(file);
        let end = start + len as u64;
        // Only the entries that overlap [start, end) are visited, so a
        // coalescing call costs the pieces it merges, not the whole mirror.
        let keys: Vec<u32> = self
            .mirror_from(file)
            .take_while(|&(key, _, _, _)| u64::from(key) < end)
            .map(|(key, _, _, _)| key)
            .collect();
        let mut suffix = Vec::new();
        for key in keys {
            let Some(&(elen, buffer, at)) = self.mirror.get(&key) else {
                continue;
            };
            let ks = u64::from(key);
            let ke = ks + u64::from(elen);
            if ke <= start || ks >= end {
                continue;
            }
            self.mirror.remove(&key);
            if ks < start {
                self.mirror.insert(key, ((start - ks) as u32, buffer, at));
            }
            if ke > end
                && let Ok(skey) = u32::try_from(end)
            {
                let off = (end - ks) as usize;
                suffix.push((skey, (ke - end) as u32, buffer, at + off));
            }
        }
        for (key, len, buffer, at) in suffix {
            self.mirror.insert(key, (len, buffer, at));
        }
        self.last_entry = None;
    }

    /// `seg`, read at `rva`, which claims the file bytes at `file`.
    fn claimed(&mut self, rva: u32, file: u32, seg: &[u8]) {
        // More than two pieces is the fragmented mirror: small claims left
        // gaps, and this claim spans them. One piece afterwards, shared when
        // the bytes agree and copied whole when they do not — either way one
        // run, not one run a piece (task FUZZ-F1).
        if self.span_pieces(file, seg.len()) > 2 {
            if self.agrees(file, seg) {
                self.forget_mirror(file, seg.len());
                self.own(rva, seg, Some(file));
            } else {
                self.own(rva, seg, None);
            }
            return;
        }
        let mut pos = 0usize;
        while pos < seg.len() {
            let f = file.saturating_add(pos as u32);
            let left = seg.len() - pos;
            let held = self
                .mirror
                .range(..=f)
                .next_back()
                .map(|(&start, &(len, buffer, at))| (start, len, buffer, at))
                .filter(|&(start, len, _, _)| u64::from(f) < u64::from(start) + u64::from(len));
            match held {
                Some((start, len, buffer, at)) => {
                    let k = left.min((u64::from(start) + u64::from(len) - u64::from(f)) as usize);
                    let from = at + (f - start) as usize;
                    let same = self.buffer(buffer)[from..from + k] == seg[pos..pos + k];
                    if same {
                        self.run(rva + pos as u32, buffer, from, k);
                    } else {
                        self.own(rva + pos as u32, &seg[pos..pos + k], None);
                    }
                    pos += k;
                }
                None => {
                    let next = self
                        .mirror
                        .range(f.saturating_add(1)..)
                        .next()
                        .map_or(u64::MAX, |(&start, _)| u64::from(start));
                    let k = (left as u64).min(next - u64::from(f)) as usize;
                    self.own(rva + pos as u32, &seg[pos..pos + k], Some(f));
                    pos += k;
                }
            }
        }
    }

    /// Copy `bytes`, read at `rva`, into the open buffer; the file bytes at
    /// `file` when they are the claimed bytes no one held yet.
    fn own(&mut self, rva: u32, bytes: &[u8], file: Option<u32>) {
        if self.open.len() + bytes.len() > RUN_LIMIT && !self.open.is_empty() {
            let full = std::mem::take(&mut self.open);
            self.buffers.push(Arc::new(full));
            self.last_entry = None;
        }
        let buffer = self.buffers.len();
        let at = self.open.len();
        self.open.extend_from_slice(bytes);
        self.run(rva, buffer, at, bytes.len());
        if let Some(file) = file {
            let len = bytes.len() as u32;
            if let Some(key) = self.last_entry
                && let Some(entry) = self.mirror.get_mut(&key)
                && u64::from(key) + u64::from(entry.0) == u64::from(file)
                && entry.1 == buffer
                && entry.2 + entry.0 as usize == at
            {
                entry.0 += len;
            } else {
                self.mirror.insert(file, (len, buffer, at));
                self.last_entry = Some(file);
            }
        }
    }

    /// Record `len` bytes of `buffer` from `at`, at `rva`: the last run
    /// grown when they continue it.
    fn run(&mut self, rva: u32, buffer: usize, at: usize, len: usize) {
        if let Some((r, b, s, l)) = self.runs.last_mut()
            && *r as usize + *l == rva as usize
            && *b == buffer
            && *s + *l == at
        {
            *l += len;
            return;
        }
        self.runs.push((rva, buffer, at, len));
    }

    fn buffer(&self, index: usize) -> &[u8] {
        match self.buffers.get(index) {
            Some(held) => held,
            None => &self.open,
        }
    }

    /// The runs, ascending: `(rva, buffer, range of the buffer)`.
    pub(crate) fn into_runs(mut self) -> Vec<(u32, Arc<Vec<u8>>, Range<usize>)> {
        if !self.open.is_empty() {
            let full = std::mem::take(&mut self.open);
            self.buffers.push(Arc::new(full));
        }
        let buffers = std::mem::take(&mut self.buffers);
        self.runs
            .into_iter()
            .map(|(rva, buffer, start, len)| {
                (rva, Arc::clone(&buffers[buffer]), start..start + len)
            })
            .collect()
    }

    /// The runs as pieces of a [`SparseImage`].
    pub(crate) fn into_pieces(self) -> Vec<(u32, Bytes)> {
        self.into_runs()
            .into_iter()
            .map(|(rva, buffer, range)| (rva, Bytes::shared(&buffer, range)))
            .collect()
    }

    /// How many runs it holds, for a test.
    #[cfg(test)]
    pub(crate) fn run_count(&self) -> usize {
        self.runs.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn image() -> SparseImage {
        SparseImage::from_pieces(
            0x10000,
            vec![
                (0x2000, vec![2u8; 0x100]),
                (0, vec![1u8; 0x40]),
                (0x2100, vec![3u8; 8]),
            ],
        )
    }

    #[test]
    fn a_read_is_the_flat_buffers_read_everywhere() {
        let sparse = image();
        let flat = sparse.to_flat();
        assert_eq!(flat.len(), 0x10000);
        for (rva, len) in [
            (0, 0x40),
            (0x3f, 2),
            (0x1ff0, 0x20),
            (0x20fc, 8),
            (0x2100, 8),
            (0x2104, 0x10),
            (0xfff0, 0x10),
            (0, 0x10000),
        ] {
            let mut buffer = vec![0xAAu8; len];
            assert!(sparse.copy_into(rva, &mut buffer));
            assert_eq!(buffer, flat[rva..rva + len], "read at {rva:#x}+{len:#x}");
            assert_eq!(
                sparse.get(rva..rva + len).as_deref(),
                Some(&flat[rva..rva + len])
            );
        }
        let mut past = [0u8; 2];
        assert!(!sparse.copy_into(0xffff, &mut past));
        assert!(sparse.get(0xffff..0x10001).is_none());
        assert_eq!(sparse.read_u32(0x2000), Some(0x0202_0202));
        assert_eq!(sparse.read_u64(0xfff8), Some(0));
        assert_eq!(sparse.read_u64(0xfff9), None);
    }

    #[test]
    fn a_range_in_one_run_or_in_little_zero_fill_is_borrowed() {
        let sparse = image();
        assert!(matches!(sparse.get(0x2010..0x2020), Some(Cow::Borrowed(_))));
        assert!(matches!(sparse.get(0x3000..0x4000), Some(Cow::Borrowed(_))));
        assert!(matches!(sparse.get(0x20f0..0x2104), Some(Cow::Owned(_))));
    }

    #[test]
    fn the_views_walk_the_address_space_without_a_gap() {
        let sparse = image();
        let mut at = 0;
        let mut walked = Vec::new();
        while let Some(chunk) = sparse.view_at(at) {
            assert!(!chunk.is_empty());
            walked.extend_from_slice(chunk);
            at += chunk.len();
        }
        assert_eq!(walked, sparse.to_flat());
    }

    #[test]
    fn a_write_into_zero_fill_is_stored_aligned_and_equal_to_the_flat_write() {
        let mut sparse = image();
        let mut flat = sparse.to_flat();
        for (rva, bytes) in [
            (0x5003usize, &[9u8, 9, 9][..]),
            (0x20fe, &[7, 7, 7, 7][..]),
            (0x3c, &[5; 8][..]),
        ] {
            assert!(sparse.write(rva, bytes));
            flat[rva..rva + bytes.len()].copy_from_slice(bytes);
        }
        assert_eq!(sparse.to_flat(), flat);
        assert!(
            sparse
                .extents()
                .all(|(rva, _)| rva % 8 == 0 || rva == 0x2108)
        );
        assert!(sparse.bytes_present() < 0x200);
        assert!(!sparse.write(0xfffe, &[1, 2, 3]));
    }

    #[test]
    fn equality_is_over_the_address_space_not_the_runs() {
        let a = image();
        let mut b = SparseImage::from_pieces(0x10000, vec![(0, vec![1u8; 0x40])]);
        b.write(0x2000, &[2u8; 0x100]);
        b.write(0x2100, &[3u8; 8]);
        b.write(0x9000, &[0u8; 0x20]);
        assert_eq!(a, b);
        b.write(0x9000, &[1]);
        assert_ne!(a, b);
        assert_ne!(a, SparseImage::zeroed(0x10000));
        assert_ne!(SparseImage::zeroed(1), SparseImage::zeroed(2));
    }

    /// Two runs over one shared buffer (addendum 3): a write into one is a
    /// patch of the words it touches (fix round 2, C1), so neither the other
    /// run nor the shared bytes change and no run is split, and `cover`
    /// patches many words in one pass.
    #[test]
    fn a_write_into_a_shared_run_reaches_no_other_run_over_the_same_bytes() {
        let file = Arc::new((0..0x100u32).map(|i| i as u8).collect::<Vec<u8>>());
        let mut image = SparseImage::from_runs(
            0x3000,
            vec![
                (0x1000, Bytes::shared(&file, 0..0x100)),
                (0x2000, Bytes::shared(&file, 0x10..0x100)),
            ],
        );
        let mut want = image.to_flat();
        assert!(
            !image.holds(0x1000..0x1008),
            "a shared run is not written in place"
        );
        assert!(image.write(0x100e, &[0xAA; 4]));
        want[0x100e..0x1012].fill(0xAA);
        assert_eq!(image.to_flat(), want);
        assert_eq!(file[0x0e..0x12], [0x0e, 0x0f, 0x10, 0x11]);
        let rvas = |image: &SparseImage| image.patches.iter().map(|p| p.rva).collect::<Vec<_>>();
        assert_eq!(rvas(&image), [0x1008, 0x1010]);
        assert_eq!(image.run_count(), 2);
        image.cover([(0x2004, 0x2006), (0x20e0, 0x20e8), (0x2ff0, 0x2ff8)]);
        assert_eq!(image.to_flat(), want);
        assert_eq!(rvas(&image), [0x1008, 0x1010, 0x2000, 0x20e0, 0x2ff0]);
        assert!(image.write(0x20e4, &[0xBB; 2]));
        want[0x20e4..0x20e6].fill(0xBB);
        assert_eq!(image.to_flat(), want);
        assert_eq!(file[0xf4..0xf6], [0xf4, 0xf5]);
        assert_eq!(image.run_count(), 2);
        assert_eq!(image.patch_count(), 5);
        // A slice stops at the first written word; the chunks carry it.
        assert_eq!(image.first_patched(0x1000..0x1100), Some(0x1008));
        assert_eq!(image.first_patched(0x1020..0x1100), None);
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig { cases: 256, ..Default::default() })]

        /// Runs over one shared buffer — the same range, overlapping
        /// ranges, owned runs between — written and covered at random:
        /// every read is the flat model's, the shared buffer never changes
        /// (addendum 3), and what the writes cost is bounded by the words
        /// they touch: no run is split, and at most sixteen bytes are stored
        /// per word written (fix round 2, C1 — the assertion that would have
        /// caught a split per relocation site).
        #[test]
        fn shared_runs_written_at_random_read_as_the_flat_model(
            ranges in proptest::collection::vec((0usize..0x300, 1usize..0x180, proptest::bool::ANY), 1..6),
            writes in proptest::collection::vec((0usize..0x2000, proptest::collection::vec(proptest::num::u8::ANY, 1..20)), 0..12),
            covers in proptest::collection::vec((0usize..0x2000, 1usize..40), 0..6),
            slices in proptest::collection::vec((0usize..0x2000, 0usize..0x300), 0..8),
        ) {
            let file = Arc::new((0..0x480u32).map(|i| (i % 253) as u8 | 1).collect::<Vec<u8>>());
            let original = file.as_ref().clone();
            let len = 0x2000usize;
            let mut pieces = Vec::new();
            let mut model = vec![0u8; len];
            // Each run at its own 0x400-aligned slot, so none overlap.
            for (index, &(start, size, owned)) in ranges.iter().enumerate() {
                let end = (start + size).min(file.len());
                let rva = 0x400 * index as u32 + 0x10;
                let bytes = if owned {
                    Bytes::Owned(file[start..end].to_vec())
                } else {
                    Bytes::shared(&file, start..end)
                };
                model[rva as usize..rva as usize + (end - start)].copy_from_slice(&file[start..end]);
                pieces.push((rva, bytes));
            }
            let mut image = SparseImage::from_runs(len, pieces);
            let (runs_before, stored_before) = cost(&image);
            let words = |at: usize, n: usize| (at + n).div_ceil(8) - at / 8;
            let touched: usize = covers.iter().map(|&(at, n)| words(at, n.min(len - at))).sum::<usize>()
                + writes.iter().map(|(at, bytes)| words(*at, bytes.len())).sum::<usize>();
            image.cover(covers.iter().map(|&(at, n)| (at, (at + n).min(len))));
            for (at, bytes) in &writes {
                let fits = at + bytes.len() <= len;
                proptest::prop_assert_eq!(image.write(*at, bytes), fits);
                if fits {
                    model[*at..at + bytes.len()].copy_from_slice(bytes);
                }
            }
            proptest::prop_assert_eq!(&image.to_flat(), &model);
            // The reads a reader makes (fix round 3, IMP-3): the chunks —
            // the owned windows a patch cuts included — and the pieces each
            // cover the address space once, with the model's bytes.
            let walk = |pieces: &mut dyn Iterator<Item = Chunk<'_>>| {
                let mut out = Vec::new();
                for chunk in pieces {
                    match chunk {
                        Chunk::Held(bytes) => out.extend_from_slice(&bytes),
                        other => out.resize(out.len() + other.len() as usize, 0),
                    }
                }
                out
            };
            let stored = Stored(&image);
            proptest::prop_assert_eq!(&walk(&mut stored.chunks(0, len as u64)), &model);
            let mut at = 0usize;
            let pieces = std::iter::from_fn(|| {
                (at < len).then(|| {
                    let piece = image.piece(at as u64, (len - at) as u64);
                    at += piece.len() as usize;
                    piece
                })
            });
            proptest::prop_assert_eq!(&walk(&mut pieces.into_iter()), &model);
            // A slice lends model bytes, or stops where it must: at the
            // first written word of the range (`Relocated`), and only there
            // for that reason.
            for &(at, n) in &slices {
                let n = n.min(len - at);
                let first_word = image
                    .patches
                    .iter()
                    .find(|p| p.end() > at && p.start() < at + n)
                    .map(|p| p.start().max(at));
                match stored.slice(at as u64, n as u64) {
                    Ok(bytes) => {
                        proptest::prop_assert_eq!(bytes, &model[at..at + n]);
                        proptest::prop_assert_eq!(first_word, None, "a slice over a written word at {:#x}+{:#x}", at, n);
                    }
                    Err(gap) if gap.kind == crate::byte_source::GapKind::Relocated => {
                        proptest::prop_assert_eq!(Some(gap.at as usize), first_word, "at {:#x}+{:#x}", at, n);
                    }
                    Err(gap) => {
                        // Another gap comes first, before any written word.
                        proptest::prop_assert!(first_word.is_none_or(|w| gap.at as usize <= w), "{:?} at {:#x}+{:#x}, word {:?}", gap, at, n, first_word);
                    }
                }
            }
            proptest::prop_assert_eq!(file.as_ref(), &original);
            proptest::prop_assert!(image.extents.windows(2).all(|w| w[0].end() <= w[1].start()));
            let (runs_after, stored_after) = cost(&image);
            proptest::prop_assert!(
                runs_after <= runs_before,
                "the writes split the runs: {} before, {} after", runs_before, runs_after
            );
            proptest::prop_assert!(
                stored_after - stored_before <= 16 * touched,
                "the writes stored {} bytes for {} words", stored_after - stored_before, touched
            );
        }
    }

    /// 4,000 sections claiming one raw range of one page repeated (fix round
    /// 3, IMP-2): the reader holds the range once and a run or so a section,
    /// not a run a page; a section whose memory holds other bytes than its
    /// claim is copied, and reads as the memory holds it.
    #[test]
    fn the_page_reader_holds_a_claimed_range_once_and_believes_no_claim_unverified() {
        let page: Vec<u8> = (0..0x1000u32).map(|i| (i % 251) as u8 | 1).collect();
        let pages = 4u32;
        let claims: Vec<Claim> = (0..4000u32)
            .map(|s| Claim {
                rva: 0x1000 + s * pages * 0x1000,
                raw_len: pages * 0x1000,
                file: 0x400,
            })
            .collect();
        let mut reader = PageReader::new(claims.clone());
        let liar = 7u32;
        let mut want = std::collections::BTreeMap::new();
        for s in 0..4000u32 {
            for p in 0..pages {
                let mut bytes = page.clone();
                if s == liar && p == 2 {
                    bytes[0x10] ^= 0xFF;
                }
                let rva = 0x1000 + (s * pages + p) * 0x1000;
                reader.push(rva, &bytes);
                want.insert(rva, bytes);
            }
        }
        let runs = reader.run_count();
        assert!(runs <= 4000 + 3, "{runs} runs for 4,000 sections");
        let runs = reader.into_runs();
        let buffers: std::collections::HashSet<*const Vec<u8>> =
            runs.iter().map(|(_, b, _)| Arc::as_ptr(b)).collect();
        let owned: usize = buffers.iter().map(|&b| buffer_len(&runs, b)).sum();
        // The claimed range — four pages of the file — once, and the lie.
        assert_eq!(owned, 0x1000 * (pages as usize + 1), "bytes held");
        for (rva, buffer, range) in &runs {
            let mut at = *rva;
            for chunk in buffer[range.clone()].chunks(0x1000) {
                let page_rva = at & !0xFFF;
                let off = (at - page_rva) as usize;
                assert_eq!(
                    chunk,
                    &want[&page_rva][off..off + chunk.len()],
                    "RVA {at:#x}"
                );
                at += chunk.len() as u32;
            }
        }
    }

    /// A page reader's runs: `(rva, buffer, range of it)`.
    type ReaderRuns = [(u32, Arc<Vec<u8>>, Range<usize>)];

    /// The length of the buffer at `pointer` among `runs`.
    fn buffer_len(runs: &ReaderRuns, pointer: *const Vec<u8>) -> usize {
        runs.iter()
            .find(|(_, b, _)| Arc::as_ptr(b) == pointer)
            .map_or(0, |(_, b, _)| b.len())
    }

    /// The `len` bytes at `rva` across `runs`, zero where no run holds them.
    fn read_runs(runs: &ReaderRuns, rva: u32, len: usize) -> Vec<u8> {
        let mut out = vec![0u8; len];
        let end = rva as usize + len;
        for (start, buffer, range) in runs {
            let s = *start as usize;
            let e = s + range.len();
            let from = s.max(rva as usize);
            let to = e.min(end);
            if from < to {
                let at = range.start + (from - s);
                out[from - rva as usize..to - rva as usize]
                    .copy_from_slice(&buffer[at..at + (to - from)]);
            }
        }
        out
    }

    /// Small claims leave gaps in the mirror; claims that span those gaps
    /// are one run each, and they read back as the bytes pushed (task
    /// FUZZ-F1, the mirror follow-up). A page that disagrees is one run of
    /// its own bytes, and it does not change the others.
    #[test]
    fn gapped_claims_coalesce_to_one_run_and_a_liar_is_copied_whole() {
        const SLICES: u32 = 8;
        const SLICE: u32 = 32;
        const STRIDE: u32 = 64;
        let span = (SLICES - 1) * STRIDE + SLICE;
        let mut file = vec![0x5Au8; span as usize];
        for i in 0..SLICES {
            let at = (i * STRIDE) as usize;
            file[at..at + SLICE as usize].fill((i as u8).wrapping_add(1));
        }
        let mut claims = Vec::new();
        let mut pushed = Vec::new();
        for i in 0..SLICES {
            let rva = 0x1000 * i;
            let bytes = file[(i * STRIDE) as usize..(i * STRIDE + SLICE) as usize].to_vec();
            claims.push(Claim {
                rva,
                raw_len: SLICE,
                file: i * STRIDE,
            });
            pushed.push((rva, bytes));
        }
        let aliases = 16u32;
        for m in 0..aliases {
            let rva = 0x100000 + m * 0x1000;
            claims.push(Claim {
                rva,
                raw_len: span,
                file: 0,
            });
            pushed.push((rva, file.clone()));
        }
        let liar_rva = 0x200000;
        let mut liar = file.clone();
        liar[10] ^= 0xff;
        claims.push(Claim {
            rva: liar_rva,
            raw_len: span,
            file: 0,
        });
        pushed.push((liar_rva, liar));

        let mut reader = PageReader::new(claims);
        for (rva, bytes) in &pushed {
            reader.push(*rva, bytes);
        }
        // One run a claim. Without the coalesce each alias is a run per
        // piece: 8 slices and 7 gaps, fifteen runs, sixteen times.
        let runs_n = reader.run_count();
        assert!(
            runs_n <= 2 * pushed.len(),
            "{runs_n} runs for {} claims",
            pushed.len()
        );
        let runs = reader.into_runs();
        for (rva, bytes) in &pushed {
            assert_eq!(read_runs(&runs, *rva, bytes.len()), *bytes, "RVA {rva:#x}");
        }
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig { cases: 64, ..Default::default() })]

        /// Random claims over one byte string: every claim reads back as the
        /// bytes pushed, and the runs stay within two a claim — a claim that
        /// spans a fragmented mirror is one run, not one run a piece.
        #[test]
        fn a_page_reader_reads_back_every_claim_in_two_runs_a_claim(
            file in proptest::collection::vec(proptest::prelude::any::<u8>(), 32..256),
            spec in proptest::collection::vec(
                (proptest::prelude::any::<u16>(), proptest::prelude::any::<u8>(), proptest::prelude::any::<bool>()),
                1..12,
            ),
        ) {
            let mut claims = Vec::new();
            let mut pushed = Vec::new();
            for (i, &(off, len, lie)) in spec.iter().enumerate() {
                let file_off = (off as usize) % file.len();
                let raw = ((len as usize) % 48).max(1).min(file.len() - file_off);
                let rva = (i as u32) * 0x1000;
                let mut bytes = file[file_off..file_off + raw].to_vec();
                if lie {
                    bytes[0] ^= 0xff;
                }
                claims.push(Claim {
                    rva,
                    raw_len: raw as u32,
                    file: file_off as u32,
                });
                pushed.push((rva, bytes));
            }
            let mut reader = PageReader::new(claims);
            for (rva, bytes) in &pushed {
                reader.push(*rva, bytes);
            }
            let runs_n = reader.run_count();
            proptest::prop_assert!(
                runs_n <= 2 * pushed.len(),
                "{} runs for {} claims",
                runs_n,
                pushed.len()
            );
            let runs = reader.into_runs();
            for (rva, bytes) in &pushed {
                let read = read_runs(&runs, *rva, bytes.len());
                proptest::prop_assert!(read == *bytes);
            }
        }
    }

    /// What an image's storage costs: its runs, and the bytes it owns (a
    /// shared run's bytes are the file's, held once) with its patches.
    fn cost(image: &SparseImage) -> (usize, usize) {
        let owned = image
            .extents
            .iter()
            .filter(|e| matches!(e.bytes, Bytes::Owned(_)))
            .map(|e| e.bytes.len())
            .sum::<usize>();
        (
            image.extents.len(),
            owned + image.patches.len() * std::mem::size_of::<Patch>(),
        )
    }

    #[test]
    fn runs_clip_to_the_range() {
        let sparse = image();
        let runs: Vec<(usize, usize)> = sparse
            .runs(0x20..0x2104)
            .map(|(rva, b)| (rva, b.len()))
            .collect();
        assert_eq!(runs, vec![(0x20, 0x20), (0x2000, 0x100), (0x2100, 4)]);
        let (from, to) = (0x3000, 0x2000);
        assert_eq!(sparse.runs(from..to).count(), 0);
    }
}
