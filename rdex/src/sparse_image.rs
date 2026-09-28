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
/// file is held once and each section is a range into it; a write — a
/// relocation, a header rewrite, the `/GS` cookie — first gives the eight-
/// byte-aligned span it touches a buffer of its own, so no write reaches
/// another section's bytes.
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
}

impl SparseImage {
    /// An address space of `len` bytes, all zero.
    pub fn zeroed(len: usize) -> Self {
        SparseImage {
            len,
            extents: Vec::new(),
        }
    }

    /// `len` bytes of address space holding `pieces`, each `(rva, bytes)`.
    /// Crate-private: the loader's constructor. The pieces must lie inside
    /// `0..len` and not overlap one another — the loader refuses an image
    /// whose sections overlap before it builds this — and an empty piece is
    /// dropped.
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
        SparseImage { len, extents }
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
        self.extents.iter().map(|e| e.bytes.len()).sum()
    }

    /// Every run of present bytes as `(rva, bytes)`, ascending. Every byte of
    /// the address space no run covers is zero. Two runs may touch; a scan
    /// that must see a pattern across the boundary of two runs asks
    /// [`get`](Self::get) for the bytes around it.
    pub fn extents(&self) -> impl Iterator<Item = (u32, &[u8])> + '_ {
        self.extents.iter().map(|e| (e.rva, &e.bytes[..]))
    }

    /// The present bytes inside `range`, as `(rva, bytes)` in address
    /// order: each run of present bytes clipped to the range. What is not in
    /// a run is zero. A range past the end is clipped to it.
    pub fn runs(&self, range: Range<usize>) -> impl Iterator<Item = (usize, &[u8])> + '_ {
        let end = range.end.min(self.len);
        let start = range.start.min(end);
        let first = self.first_ending_after(start);
        self.extents[first..]
            .iter()
            .take_while(move |e| e.start() < end)
            .filter_map(move |e| {
                let from = e.start().max(start);
                let to = e.end().min(end);
                (from < to).then(|| (from, &e.bytes[from - e.start()..to - e.start()]))
            })
    }

    /// The present bytes inside `range` as stretches, `(rva, bytes)` in
    /// address order: [`runs`](Self::runs) with runs that touch joined, so
    /// that between two stretches there is always zero fill — a pattern with
    /// no zero byte in it lies inside one stretch or nowhere. A stretch of one
    /// run is borrowed; joining copies, and what it copies is bytes present.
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

    /// The longest borrowed view that begins at `rva`: the rest of the run
    /// of present bytes holding it, or — in zero fill — zeros up to the next
    /// run, the end of the address space or [`ZERO_CHUNK`] bytes, whichever
    /// is first. `None` at or past the end. Asked again at `rva + len`, it
    /// continues, so a walk of these views reads the whole address space
    /// without allocating.
    pub fn view_at(&self, rva: usize) -> Option<&[u8]> {
        if rva >= self.len {
            return None;
        }
        let index = self.first_ending_after(rva);
        match self.extents.get(index) {
            Some(e) if e.start() <= rva => Some(&e.bytes[rva - e.start()..]),
            next => {
                let stop = next.map_or(self.len, Extent::start);
                Some(&ZEROS[..(stop - rva).min(ZERO_CHUNK)])
            }
        }
    }

    /// Whether `rva` is in a run of present bytes, and where that run — or
    /// the zero fill `rva` lies in — ends: `(true, end of the run)` or
    /// `(false, start of the next run or the end of the address space)`.
    /// `None` at or past the end.
    pub fn stretch_at(&self, rva: usize) -> Option<(bool, usize)> {
        if rva >= self.len {
            return None;
        }
        let index = self.first_ending_after(rva);
        Some(match self.extents.get(index) {
            Some(e) if e.start() <= rva => (true, e.end()),
            next => (false, next.map_or(self.len, Extent::start)),
        })
    }

    /// Copy the `into.len()` bytes at `rva` into `into` — zero where nothing
    /// is stored. `false`, and `into` untouched, when the range runs past
    /// the end of the address space. [`ByteSource::read_into`] is the public
    /// door.
    pub(crate) fn copy_into(&self, rva: usize, into: &mut [u8]) -> bool {
        let Some(end) = rva.checked_add(into.len()).filter(|&end| end <= self.len) else {
            return false;
        };
        let mut at = rva;
        while at < end {
            let chunk = self.view_at(at).expect("inside the address space");
            let take = chunk.len().min(end - at);
            into[at - rva..at - rva + take].copy_from_slice(&chunk[..take]);
            at += take;
        }
        true
    }

    /// The bytes of `range`: borrowed when it lies inside one run of present
    /// bytes, or wholly in zero fill and at most [`ZERO_CHUNK`] bytes long;
    /// assembled into a buffer of `range.len()` bytes otherwise. `None` when
    /// the range runs past the end of the address space (or is reversed).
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

    /// The bytes of `range` borrowed, when one run of stored bytes holds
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
        for e in &self.extents {
            flat[e.start()..e.end()].copy_from_slice(&e.bytes);
        }
        flat
    }

    /// Write `bytes` at `rva`, storing any of it that falls in zero fill as a
    /// new run, and giving any of it that falls in a shared run a buffer of
    /// its own first. `false`, and nothing written, when the range runs past
    /// the end of the address space. Crate-private: the loader's
    /// relocations, its header rewrites, and `PeProcess`'s `/GS` cookie.
    pub(crate) fn write(&mut self, rva: usize, bytes: &[u8]) -> bool {
        let Some(end) = rva.checked_add(bytes.len()).filter(|&end| end <= self.len) else {
            return false;
        };
        if bytes.is_empty() {
            return true;
        }
        if !self.holds(rva..end) {
            self.cover([(rva, end)]);
        }
        let mut index = self.first_ending_after(rva);
        let mut at = rva;
        while at < end {
            let e = &mut self.extents[index];
            debug_assert!(e.start() <= at, "cover left {at:#x} in zero fill");
            let start = e.start();
            let take = (e.end() - at).min(end - at);
            let from = at - start;
            let Bytes::Owned(owned) = &mut e.bytes else {
                unreachable!("cover left {at:#x} in a shared run");
            };
            owned[from..from + take].copy_from_slice(&bytes[at - rva..at - rva + take]);
            at += take;
            index += 1;
        }
        true
    }

    /// Make every byte of `spans` (`(start, end)` ranges inside the address
    /// space) present in a buffer of its own run, in one pass: zeros where it
    /// was zero fill, a copy of the shared bytes where a shared run held it.
    /// The relocation walk covers every site it will write before it writes
    /// any, so a hostile table of many sites costs one rebuild of the run
    /// list, not one insertion per site. Each span is widened to eight-byte
    /// alignment (clipped to its neighbours and the end), so a scan of
    /// aligned words over it stays aligned: at most sixteen bytes a site, and
    /// a site is two bytes of `.reloc`.
    pub(crate) fn cover(&mut self, spans: impl IntoIterator<Item = (usize, usize)>) {
        let mut wanted: Vec<(usize, usize)> = spans
            .into_iter()
            .filter(|&(start, end)| start < end && end <= self.len)
            .map(|(start, end)| {
                (
                    start & !7,
                    end.checked_next_multiple_of(8).unwrap_or(end).min(self.len),
                )
            })
            .collect();
        if wanted.is_empty() {
            return;
        }
        wanted.sort_unstable();
        // Merge, then sort each span into zero fill (`gaps`) and the parts
        // of shared runs it covers (`owned`, as `(run index, from, to)` in
        // address order).
        let mut merged: Vec<(usize, usize)> = Vec::new();
        for (start, end) in wanted {
            match merged.last_mut() {
                Some(last) if start <= last.1 => last.1 = last.1.max(end),
                _ => merged.push((start, end)),
            }
        }
        let mut gaps: Vec<(usize, usize)> = Vec::new();
        let mut owned: Vec<(usize, usize, usize)> = Vec::new();
        for (start, end) in merged {
            let mut at = start;
            let mut index = self.first_ending_after(start);
            while let Some(e) = self.extents.get(index)
                && e.start() < end
            {
                if e.start() > at {
                    gaps.push((at, e.start()));
                }
                if matches!(e.bytes, Bytes::Shared { .. }) {
                    owned.push((index, e.start().max(start), e.end().min(end)));
                }
                at = e.end();
                index += 1;
            }
            if at < end {
                gaps.push((at, end));
            }
        }
        if gaps.is_empty() && owned.is_empty() {
            return;
        }
        let old = std::mem::take(&mut self.extents);
        let mut extents = Vec::with_capacity(old.len() + gaps.len() + 2 * owned.len());
        let mut owned = owned.into_iter().peekable();
        for (index, e) in old.into_iter().enumerate() {
            if owned.peek().is_none_or(|&(at, _, _)| at != index) {
                extents.push(e);
                continue;
            }
            let base = e.start();
            let end = e.end();
            let Bytes::Shared { file, start, .. } = e.bytes else {
                unreachable!("only a shared run is split");
            };
            let shared = |from: usize, to: usize| Extent {
                rva: from as u32,
                bytes: Bytes::Shared {
                    file: Arc::clone(&file),
                    start: start + (from - base),
                    len: to - from,
                },
            };
            let mut at = base;
            while let Some(&(_, from, to)) = owned.peek().filter(|&&(at, _, _)| at == index) {
                owned.next();
                if from > at {
                    extents.push(shared(at, from));
                }
                extents.push(Extent {
                    rva: from as u32,
                    bytes: Bytes::Owned(file[start + (from - base)..start + (to - base)].to_vec()),
                });
                at = to;
            }
            if at < end {
                extents.push(shared(at, end));
            }
        }
        extents.extend(gaps.into_iter().map(|(start, end)| Extent {
            rva: start as u32,
            bytes: Bytes::Owned(vec![0u8; end - start]),
        }));
        extents.sort_by_key(|e| e.rva);
        self.extents = extents;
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
    /// write of it stores in place. A read of a range inside any one run
    /// borrows; a shared run is written only after [`cover`](Self::cover).
    pub(crate) fn holds(&self, range: Range<usize>) -> bool {
        let index = self.first_ending_after(range.start);
        self.extents.get(index).is_some_and(|e| {
            e.start() <= range.start && range.end <= e.end() && matches!(e.bytes, Bytes::Owned(_))
        })
    }

    /// The index of the first run that ends after `rva` — the run holding
    /// `rva`, or the first one above it.
    fn first_ending_after(&self, rva: usize) -> usize {
        self.extents.partition_point(|e| e.end() <= rva)
    }
}

/// A sparse image read as what it stores: [`SparseImage::piece`] as a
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
        self.0.piece(at, max)
    }
}

impl SparseImage {
    /// The piece of storage at `at`, at most `max` bytes: a run of stored
    /// bytes, borrowed, or what is not stored up to the next run (or the
    /// end), as one [`Chunk::Zero`].
    pub(crate) fn piece(&self, at: u64, max: u64) -> Chunk<'_> {
        let len = self.len as u64;
        let max = max.min(len.saturating_sub(at)).max(1);
        let Ok(rva) = usize::try_from(at) else {
            return Chunk::Zero(max);
        };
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
            .finish()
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

    /// Two runs over one shared buffer (addendum 3): a write into one gives
    /// the aligned span it touches a buffer of its own, so neither the other
    /// run nor the shared bytes change, and `cover` does the same for many
    /// spans in one pass.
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
        assert!(image.holds(0x1008..0x1018));
        assert!(!image.holds(0x1018..0x1020));
        image.cover([(0x2004, 0x2006), (0x20e0, 0x20e8), (0x2ff0, 0x2ff8)]);
        assert_eq!(image.to_flat(), want);
        assert!(image.holds(0x2000..0x2008));
        assert!(image.holds(0x20e0..0x20e8));
        assert!(!image.holds(0x2040..0x2048));
        assert!(image.write(0x20e4, &[0xBB; 2]));
        want[0x20e4..0x20e6].fill(0xBB);
        assert_eq!(image.to_flat(), want);
        assert_eq!(file[0xf4..0xf6], [0xf4, 0xf5]);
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
            proptest::prop_assert_eq!(image.to_flat(), model);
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

    /// What an image's storage costs: its runs, and the bytes it owns (a
    /// shared run's bytes are the file's, held once).
    fn cost(image: &SparseImage) -> (usize, usize) {
        let owned = image
            .extents
            .iter()
            .filter(|e| matches!(e.bytes, Bytes::Owned(_)))
            .map(|e| e.bytes.len())
            .sum();
        (image.extents.len(), owned)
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
