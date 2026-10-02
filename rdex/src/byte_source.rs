//! One way to read an image's bytes, whatever holds them (task FUZZ-F1 fix
//! round 1): a [`ByteSource`] answers a range as [`Chunk`]s — bytes it
//! holds, a length the format says is zero, or a length nothing holds —
//! so a scanner (strings, pointer slots, a page map) is written once and
//! walks a file's image and a module in a dump alike, at the cost of what
//! is held, and never mistakes an uncaptured page for zeros.
//!
//! Two sources implement it:
//!
//! * [`PeImage`](crate::pe_image::PeImage) — a loaded file, RVA-indexed: what
//!   the loader copied out of the file is [`Chunk::Held`]; a section's tail
//!   past its raw data, and the headers' page past `SizeOfHeaders`, are
//!   [`Chunk::Zero`]; space no section or header claims is
//!   [`Chunk::Unmapped`]; raw data a section declares past the end of a
//!   short file (a lenient load) is [`Chunk::Truncated`]; a page a memory
//!   did not hold, for an image read back out of one, is [`Chunk::Absent`].
//!   A word written after the load (a moved image's relocation sites) is
//!   applied by `chunks` and `read_into`, and is a
//!   [`GapKind::Relocated`] gap to `slice`.
//! * [`ModuleBytes`] — a module mapped at a base in any
//!   [`MemoryTrait`](remu64::memory::MemoryTrait), RVA-indexed too, read
//!   through [`MemoryTrait::stretch_at`](remu64::memory::MemoryTrait::stretch_at):
//!   what the memory holds is [`Chunk::Held`], what it maps as zeros
//!   [`Chunk::Zero`], and what it does not map — a page a dump did not
//!   capture — [`Chunk::Absent`].
//!
//! # Two answers that differ between the doors
//!
//! * A raw page of the file that holds only zeros is [`Chunk::Held`] from a
//!   loaded [`PeImage`](crate::pe_image::PeImage) — the loader copied it — and
//!   [`Chunk::Zero`] from the same image read back out of memory
//!   ([`PeImage::from_mapped_memory`](crate::pe_image::PeImage::from_mapped_memory)),
//!   which cannot tell a page of zeros from zero fill and does not store one.
//!   The bytes are the same.
//! * A page a dump did not capture is [`Chunk::Absent`] through both doors
//!   over it: `ModuleBytes`, and the image read back out of the dump, which
//!   keeps the ranges it could not read (fix round 2, I1).
//!
//! # Why five states, each measured
//!
//! A state is folded into another only where the host reads the two the
//! same (task FUZZ-F1 fix round 1, `loader_parity_oracle.rs` leg 5, both
//! widths, 2026-09-28, `LoadLibraryExW(DONT_RESOLVE_DLL_REFERENCES)` then
//! `VirtualQuery` and a one-byte read):
//!
//! * `Zero` — the headers' page past `SizeOfHeaders` is `MEM_COMMIT`,
//!   `PAGE_READONLY`, and reads zero; a section's tail past its raw data is
//!   committed with the section's protection and reads zero.
//! * `Unmapped` — the space from the last section's end to `SizeOfImage` is
//!   `MEM_RESERVE` with no access, and a read of it faults
//!   (`0xC0000005`); an image with space between two sections, or between
//!   the headers' page and the first section, is refused outright
//!   (`ERROR_BAD_EXE_FORMAT`), so no read of that space is zero either.
//! * `Truncated` — a file shorter than the raw data its sections declare is
//!   refused as an image (`pe_image_host_oracle.rs`, three cuts, both
//!   widths): the file does not hold those bytes and nothing says they are
//!   zero.
//! * `Absent` — a page a dump did not capture: no source holds it.
//!
//! # The three doors
//!
//! * [`ByteSource::chunks`] (and [`ByteSource::chunks_with`], which asks a
//!   [`CancelProbe`](crate::cancel::CancelProbe) at every chunk): a range of
//!   any size, in order. A stretch of zero fill or of absent bytes is one
//!   piece, whatever its length; held bytes are borrowed where the source
//!   lends them (a `SparseImage` always does; a memory does where its
//!   `find_region` answers, and otherwise one page is copied).
//! * [`ByteSource::read_into`]: a few bytes into a buffer the caller holds —
//!   a pointer, a header, an instruction window — zeros where the source
//!   says zero, and a [`SliceGap`] naming the first absent byte.
//! * [`ByteSource::slice`]: a range as one borrowed slice, when it lies in
//!   one held piece; otherwise a [`SliceGap`] says where it stops being held
//!   and why — zero fill, absent, the edge of the piece into the next held
//!   one, or the end.
//!
//! No door allocates what a range declares: `chunks` allocates nothing (or a
//! page, for a memory that lends no region), `read_into` fills the caller's
//! buffer, `slice` borrows.

use std::borrow::Cow;
use std::fmt;

use remu64::memory::{MemoryTrait, Stretch};

use crate::cancel::{CancelProbe, Cancelled};

/// One piece of a range: bytes the source holds, or a length it does not.
///
/// `#[non_exhaustive]` (fix round 2): a state a later source measures is
/// added without a break; a scanner's match ends in an arm that treats an
/// unknown piece as bytes it does not have.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Chunk<'a> {
    /// Bytes the source holds. Borrowed from it when it lends them.
    Held(Cow<'a, [u8]>),
    /// This many bytes the format says are zero: a section's tail past its
    /// raw data, the headers' page past `SizeOfHeaders`, a memory's pages
    /// it maps as zeros. The host reads them as zero.
    Zero(u64),
    /// This many bytes of the image's address space that no section and no
    /// header claims: past the last section, or between two. The host
    /// leaves them reserved and faults on a read (or refuses the image).
    Unmapped(u64),
    /// This many bytes of raw data a section declares past the end of the
    /// file: a lenient load of a short file. The file does not hold them,
    /// and the host refuses the image.
    Truncated(u64),
    /// This many bytes no source holds: a page a dump did not capture. Not
    /// zeros — a scanner that treats them as zeros answers for bytes it
    /// never saw.
    Absent(u64),
}

impl Chunk<'_> {
    /// How many bytes of the range this piece covers.
    pub fn len(&self) -> u64 {
        match self {
            Chunk::Held(bytes) => bytes.len() as u64,
            Chunk::Zero(len)
            | Chunk::Unmapped(len)
            | Chunk::Truncated(len)
            | Chunk::Absent(len) => *len,
        }
    }

    /// Whether the piece covers no byte; a walk never yields one.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Why a range is not one borrowed slice ([`ByteSource::slice`]), or not
/// readable ([`ByteSource::read_into`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum GapKind {
    /// The byte at the gap reads as zero: zero fill. Readable, never lent.
    Zero,
    /// No source holds the byte at the gap.
    Absent,
    /// The byte at the gap is in no section or header of the image.
    Unmapped,
    /// The byte at the gap is raw data the file is too short to hold.
    Truncated,
    /// The byte at the gap is held, in the next piece: the range crosses
    /// from one held piece into another (the end of one section's bytes and
    /// the start of the next). Readable, not as one slice.
    Split,
    /// The byte at the gap is held, but the source cannot lend it — a
    /// memory whose `find_region` answers nothing there (a `CowMemory`'s
    /// base behind its overlay): readable with `read_into`, not as a slice.
    Unlent,
    /// The range runs past the end of the source.
    End,
    /// The byte at the gap is a word written after the load — a relocation
    /// site of a moved image, a header field the loader rewrote, the `/GS`
    /// cookie — stored apart from the bytes around it (task FUZZ-F1 fix
    /// round 2, C1): readable with `read_into` and through `chunks`, which
    /// apply it; not lent as part of a slice. `at` is where the borrowable
    /// bytes end.
    Relocated,
}

/// Where a range stops being what was asked for, and why.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct SliceGap {
    /// The first offset (an RVA) at which the range is not held in the
    /// piece it began in.
    pub at: u64,
    /// What is there instead.
    pub kind: GapKind,
}

impl fmt::Display for SliceGap {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let why = match self.kind {
            GapKind::Zero => "zero fill begins there",
            GapKind::Absent => "no source holds the byte there",
            GapKind::Unmapped => "no section or header of the image claims the byte there",
            GapKind::Truncated => "the byte there is raw data the file is too short to hold",
            GapKind::Split => "the next held piece begins there",
            GapKind::Unlent => "the source holds the bytes there but cannot lend them",
            GapKind::End => "the source ends there",
            GapKind::Relocated => {
                "the byte there was written after the load (a relocation site), and is read with read_into"
            }
        };
        write!(
            f,
            "the range stops being one held piece at {:#x}: {why}",
            self.at
        )
    }
}

impl std::error::Error for SliceGap {}

/// A range of bytes read in pieces — see the [module documentation](self).
/// Offsets are RVAs for both sources here.
pub trait ByteSource {
    /// How many bytes the source spans: an image's `SizeOfImage`.
    fn byte_len(&self) -> u64;

    /// The piece that begins at `at` (below [`byte_len`](Self::byte_len)),
    /// no longer than `max` bytes (at least one). The one method a source
    /// writes; the doors are built on it.
    fn chunk_at(&self, at: u64, max: u64) -> Chunk<'_>;

    /// The `len` bytes at `at`, in order, as [`Chunk`]s covering the range
    /// exactly (clipped to the end of the source).
    fn chunks(&self, at: u64, len: u64) -> Chunks<'_, Self>
    where
        Self: Sized,
    {
        Chunks::new(self, at, len)
    }

    /// [`chunks`](Self::chunks), asking `probe` before every chunk: once it
    /// answers `true` the walk yields one `Err(Cancelled)` and ends (the R8
    /// contract — nothing after the answer is handed out). A held chunk is
    /// at most [`CANCEL_CHUNK`] bytes, so what a caller does with one chunk
    /// — a strings scan, a hash — is bounded between two asks: a whole
    /// section of `msedge.dll` is 250 MB in one piece.
    fn chunks_with<'a>(
        &'a self,
        at: u64,
        len: u64,
        probe: &'a CancelProbe,
    ) -> CancellableChunks<'a, Self>
    where
        Self: Sized,
    {
        CancellableChunks {
            inner: Chunks {
                held_limit: CANCEL_CHUNK,
                ..Chunks::new(self, at, len)
            },
            probe,
            done: false,
        }
    }

    /// Copy the `into.len()` bytes at `at` into `into`: held bytes as held,
    /// zero fill as zeros. A [`SliceGap`] at the first byte that is neither
    /// — `Absent`, `Unmapped`, `Truncated` — or `End` past the source, and
    /// `into` holds what was read before it. The copy is the caller's buffer long: the door for a
    /// pointer, a header, an instruction window.
    fn read_into(&self, at: u64, into: &mut [u8]) -> Result<(), SliceGap> {
        let len = into.len() as u64;
        let end = at.checked_add(len).ok_or(SliceGap {
            at,
            kind: GapKind::End,
        })?;
        if end > self.byte_len() {
            return Err(SliceGap {
                at: self.byte_len().max(at),
                kind: GapKind::End,
            });
        }
        let mut done = 0u64;
        while done < len {
            let chunk = self.chunk_at(at + done, len - done);
            let n = chunk.len().min(len - done);
            // A source that answers an empty piece has not answered: a gap,
            // never a piece to ask for again (fix round 2).
            if n == 0 {
                return Err(SliceGap {
                    at: at + done,
                    kind: GapKind::Absent,
                });
            }
            let to = &mut into[done as usize..(done + n) as usize];
            match chunk {
                Chunk::Held(bytes) => to.copy_from_slice(&bytes[..n as usize]),
                Chunk::Zero(_) => to.fill(0),
                other => {
                    return Err(SliceGap {
                        at: at + done,
                        kind: gap_kind(&other),
                    });
                }
            }
            done += n;
        }
        Ok(())
    }

    /// The `len` bytes at `at` as one borrowed slice, when they lie in one
    /// held piece the source lends. Otherwise where they stop being that,
    /// and why: `Zero` where zero fill begins (the common answer for a
    /// whole section, whose raw data ends before its mapped extent),
    /// `Absent`, `Split` where the next held piece begins (two sections'
    /// bytes touching), `End`. An empty range is an empty slice when it
    /// starts at or before the end, and `End` past it, as
    /// [`read_into`](Self::read_into) answers.
    fn slice(&self, at: u64, len: u64) -> Result<&[u8], SliceGap> {
        slice_by_chunks(self, at, len)
    }
}

/// [`ByteSource::slice`] from [`ByteSource::chunk_at`] alone: the default,
/// and what a source that overrides `slice` asks after its own check.
pub(crate) fn slice_by_chunks<S: ByteSource + ?Sized>(
    source: &S,
    at: u64,
    len: u64,
) -> Result<&[u8], SliceGap> {
    // An empty range is an empty slice at or before the end and `End` past
    // it, as `read_into` and `<[u8]>::get(at..at)` answer.
    if len == 0 {
        return if at <= source.byte_len() {
            Ok(&[])
        } else {
            Err(SliceGap {
                at,
                kind: GapKind::End,
            })
        };
    }
    let end = at.checked_add(len).ok_or(SliceGap {
        at,
        kind: GapKind::End,
    })?;
    if at >= source.byte_len() {
        return Err(SliceGap {
            at,
            kind: GapKind::End,
        });
    }
    match source.chunk_at(at, len) {
        Chunk::Held(Cow::Borrowed(bytes)) if bytes.len() as u64 >= len => {
            Ok(&bytes[..len as usize])
        }
        Chunk::Held(Cow::Owned(_)) => Err(SliceGap {
            at,
            kind: GapKind::Unlent,
        }),
        Chunk::Held(Cow::Borrowed(held)) => {
            let stop = at + held.len() as u64;
            let kind = if stop >= source.byte_len() {
                GapKind::End
            } else {
                match source.chunk_at(stop, end - stop) {
                    Chunk::Held(Cow::Borrowed(_)) => GapKind::Split,
                    Chunk::Held(Cow::Owned(_)) => GapKind::Unlent,
                    other => gap_kind(&other),
                }
            };
            Err(SliceGap { at: stop, kind })
        }
        other => Err(SliceGap {
            at,
            kind: gap_kind(&other),
        }),
    }
}

/// The gap a piece that is not held makes.
fn gap_kind(chunk: &Chunk<'_>) -> GapKind {
    match chunk {
        Chunk::Held(_) => GapKind::Split,
        Chunk::Zero(_) => GapKind::Zero,
        Chunk::Unmapped(_) => GapKind::Unmapped,
        Chunk::Truncated(_) => GapKind::Truncated,
        Chunk::Absent(_) => GapKind::Absent,
    }
}

/// The walk [`ByteSource::chunks`] answers; over a `&dyn ByteSource`,
/// [`Chunks::new`] builds it.
pub struct Chunks<'a, S: ByteSource + ?Sized> {
    source: &'a S,
    at: u64,
    end: u64,
    /// The longest held chunk handed out: unlimited for [`chunks`], and
    /// [`CANCEL_CHUNK`] for [`chunks_with`].
    ///
    /// [`chunks`]: ByteSource::chunks
    /// [`chunks_with`]: ByteSource::chunks_with
    held_limit: u64,
}

/// The longest held chunk [`ByteSource::chunks_with`] hands out between two
/// asks of its probe: 1 MiB, the loader's own copy step between two asks of
/// a cancellable load (task R8), about a millisecond of a byte-at-a-time
/// scan in a release build.
pub const CANCEL_CHUNK: u64 = 1 << 20;

impl<'a, S: ByteSource + ?Sized> Chunks<'a, S> {
    /// The `len` bytes of `source` at `at`, clipped to its end.
    pub fn new(source: &'a S, at: u64, len: u64) -> Self {
        let end = at.saturating_add(len).min(source.byte_len());
        Chunks {
            source,
            at: at.min(end),
            end,
            held_limit: u64::MAX,
        }
    }
}

impl<'a, S: ByteSource + ?Sized> Iterator for Chunks<'a, S> {
    type Item = Chunk<'a>;

    fn next(&mut self) -> Option<Chunk<'a>> {
        if self.at >= self.end {
            return None;
        }
        let max = self.end - self.at;
        let held = max.min(self.held_limit);
        let chunk = match self.source.chunk_at(self.at, max) {
            Chunk::Held(Cow::Borrowed(b)) if b.len() as u64 > held => {
                Chunk::Held(Cow::Borrowed(&b[..held as usize]))
            }
            Chunk::Held(Cow::Owned(mut b)) if b.len() as u64 > held => {
                b.truncate(held as usize);
                Chunk::Held(Cow::Owned(b))
            }
            Chunk::Zero(len) => Chunk::Zero(len.min(max)),
            Chunk::Unmapped(len) => Chunk::Unmapped(len.min(max)),
            Chunk::Truncated(len) => Chunk::Truncated(len.min(max)),
            Chunk::Absent(len) => Chunk::Absent(len.min(max)),
            other => other,
        };
        // A source that answers an empty piece would never end: take one
        // byte as absent rather than loop.
        let step = chunk.len().max(1);
        let chunk = if chunk.is_empty() {
            Chunk::Absent(1)
        } else {
            chunk
        };
        self.at += step;
        Some(chunk)
    }
}

/// The walk [`ByteSource::chunks_with`] answers.
pub struct CancellableChunks<'a, S: ByteSource + ?Sized> {
    inner: Chunks<'a, S>,
    probe: &'a CancelProbe,
    done: bool,
}

impl<'a, S: ByteSource + ?Sized> Iterator for CancellableChunks<'a, S> {
    type Item = Result<Chunk<'a>, Cancelled>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }
        if (self.probe)() {
            self.done = true;
            return Some(Err(Cancelled));
        }
        let next = self.inner.next();
        if next.is_none() {
            self.done = true;
        }
        next.map(Ok)
    }
}

/// A module mapped at `base` in a memory, read as a [`ByteSource`] in RVAs —
/// a module of a dump, or one an engine holds.
///
/// **It reads a memory made of whole pages.** Where the memory lends no
/// region and answers no stretch, it copies a page at a time, and a byte it
/// cannot read is found by reading byte by byte from there to the page's
/// end: exact, and at most a page of one-byte reads, for a memory that
/// maps part of a page (fix round 2). Every backing in `remu64` and
/// `rdex` maps whole pages, where none of that is paid.
pub struct ModuleBytes<'m> {
    memory: &'m dyn MemoryTrait,
    base: u64,
    len: u64,
}

/// The page a [`ModuleBytes`] copies when its memory lends no region.
const COPY_PAGE: u64 = 0x1000;

impl<'m> ModuleBytes<'m> {
    /// The `len` bytes at `base` in `memory` (a module's `SizeOfImage`, as
    /// [`mapped_headers`](crate::pe_image::mapped_headers) reads it).
    pub fn new(memory: &'m dyn MemoryTrait, base: u64, len: u64) -> Self {
        let len = len.min(u64::MAX - base);
        ModuleBytes { memory, base, len }
    }

    /// The module whose headers are at `base`: its `SizeOfImage` from them.
    pub fn of(memory: &'m dyn MemoryTrait, base: u64) -> anyhow::Result<Self> {
        let headers = crate::pe_image::mapped_headers(memory, base)?;
        Ok(Self::new(memory, base, u64::from(headers.size_of_image)))
    }

    /// Where the module is mapped.
    pub fn base(&self) -> u64 {
        self.base
    }
}

impl ByteSource for ModuleBytes<'_> {
    fn byte_len(&self) -> u64 {
        self.len
    }

    fn chunk_at(&self, at: u64, max: u64) -> Chunk<'_> {
        let max = max.min(self.len.saturating_sub(at)).max(1);
        let address = self.base + at;
        let clip = |end: u64| end.saturating_sub(address).clamp(1, max);
        let held_end = match self.memory.stretch_at(address) {
            Stretch::Absent { end } => return Chunk::Absent(clip(end)),
            Stretch::Zero { end } => return Chunk::Zero(clip(end)),
            Stretch::Held { end } => Some(clip(end)),
            _ => None,
        };
        if let Some(region) = self.memory.find_region(address)
            && region.contains(address)
        {
            let from = region.offset(address);
            let lent = &region.data[from..];
            let n = (lent.len() as u64).min(held_end.unwrap_or(max)).min(max);
            return Chunk::Held(Cow::Borrowed(&lent[..n as usize]));
        }
        // No region lent: a page, or up to the end of the held stretch,
        // copied; a byte the memory cannot read is absent.
        let page_end = (address / COPY_PAGE + 1) * COPY_PAGE;
        let n = (page_end - address).min(held_end.unwrap_or(max)).min(max);
        let mut copy = vec![0u8; n as usize];
        if self.memory.read(address, &mut copy).is_ok() {
            return Chunk::Held(Cow::Owned(copy));
        }
        // Part of it is unreadable. A memory maps whole pages, or at least
        // a readable part of a page that runs to its end (a region that
        // starts inside it) or from its start (one that ends inside it), so
        // readability is one change across the piece, and a bisection finds
        // where (fix round 3, M1: a byte-by-byte walk made 4,095 failed
        // reads of an absent page). The first byte unreadable: the piece is
        // absent to the first byte that reads — the whole piece when its
        // last byte does not. The first byte readable: it is held to the
        // last prefix that reads.
        let n = copy.len();
        let reads = |from: usize, to: usize, into: &mut [u8]| {
            self.memory
                .read(address + from as u64, &mut into[from..to])
                .is_ok()
        };
        let mut probe = [0u8; COPY_PAGE as usize];
        if !reads(0, 1, &mut probe) {
            if !reads(n - 1, n, &mut probe) {
                return Chunk::Absent(n as u64);
            }
            // The first readable byte lies in (0, n - 1].
            let (mut low, mut high) = (0usize, n - 1);
            while high - low > 1 {
                let middle = (low + high) / 2;
                if reads(middle, middle + 1, &mut probe) {
                    high = middle;
                } else {
                    low = middle;
                }
            }
            return Chunk::Absent(high as u64);
        }
        // The longest readable prefix, of length in [1, n).
        let (mut low, mut high) = (1usize, n);
        while high - low > 1 {
            let middle = (low + high) / 2;
            if reads(0, middle, &mut copy) {
                low = middle;
            } else {
                high = middle;
            }
        }
        let good = low;
        let _ = reads(0, good, &mut copy);
        copy.truncate(good);
        Chunk::Held(Cow::Owned(copy))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sparse_image::{SparseImage, Stored};
    use proptest::prelude::*;
    use remu64::Permission;
    use remu64::memory::{CowMemory, OwnedMemory};
    use std::sync::Arc;

    /// The concatenation of a walk, with `None` for a byte that is not
    /// held or zero (unmapped, truncated, absent).
    fn walked(source: &dyn ByteSource, at: u64, len: u64) -> Vec<Option<u8>> {
        let mut out = Vec::new();
        for chunk in Chunks::new(source, at, len) {
            assert!(!chunk.is_empty(), "an empty piece");
            match chunk {
                Chunk::Held(bytes) => out.extend(bytes.iter().map(|&b| Some(b))),
                Chunk::Zero(n) => out.extend(std::iter::repeat_n(Some(0), n as usize)),
                other => out.extend(std::iter::repeat_n(None, other.len() as usize)),
            }
        }
        out
    }

    /// A sparse image from `len`, disjoint pieces cut from `cuts`, and
    /// writes that may land anywhere (over runs, into zero fill, across).
    fn sparse(len: usize, cuts: &[(usize, usize, u8)], writes: &[(usize, Vec<u8>)]) -> SparseImage {
        let mut pieces: Vec<(u32, Vec<u8>)> = Vec::new();
        let mut at = 0usize;
        for &(gap, size, seed) in cuts {
            let start = at + gap;
            let end = (start + size).min(len);
            if start >= end {
                break;
            }
            let bytes = (0..end - start)
                .map(|i| seed.wrapping_add(i as u8) | 1)
                .collect();
            pieces.push((start as u32, bytes));
            at = end;
        }
        let mut image = SparseImage::from_pieces(len, pieces);
        for (rva, bytes) in writes {
            image.write(rva % len, bytes);
        }
        image
    }

    proptest! {
        #![proptest_config(ProptestConfig { cases: 256, ..ProptestConfig::default() })]

        /// Over random sparse images (runs, gaps, writes over runs and
        /// into zero fill, zero tails): every range walked is the flat
        /// buffer's range; `read_into` agrees with both; `slice` answers
        /// the flat bytes, or a gap whose kind is the piece that begins
        /// there.
        #[test]
        fn a_sparse_images_walk_is_its_flat_buffer(
            len in 1usize..0x6000,
            cuts in proptest::collection::vec((0usize..0x800, 1usize..0x900, any::<u8>()), 0..8),
            writes in proptest::collection::vec((any::<usize>(), proptest::collection::vec(any::<u8>(), 1..16)), 0..6),
            at in 0u64..0x6800,
            n in 0u64..0x3000,
        ) {
            let sparse_image = sparse(len, &cuts, &writes);
            let flat = sparse_image.to_flat();
            let image = Stored(&sparse_image);
            let end = at.saturating_add(n).min(len as u64);
            let expected: Vec<Option<u8>> = if at < end {
                flat[at as usize..end as usize].iter().map(|&b| Some(b)).collect()
            } else {
                Vec::new()
            };
            prop_assert_eq!(walked(&image, at, n), expected);
            let mut buffer = vec![0xAAu8; n as usize];
            match image.read_into(at, &mut buffer) {
                Ok(()) => {
                    prop_assert!(at + n <= len as u64);
                    prop_assert_eq!(&buffer[..], &flat[at as usize..(at + n) as usize]);
                }
                Err(gap) => {
                    prop_assert_eq!(gap.kind, GapKind::End);
                    prop_assert!(at + n > len as u64);
                }
            }
            match image.slice(at, n) {
                Ok(bytes) => {
                    prop_assert_eq!(bytes.len() as u64, n);
                    prop_assert_eq!(bytes, &flat[at as usize..(at + n) as usize]);
                }
                Err(gap) => {
                    prop_assert!(gap.at >= at && gap.at <= at + n);
                    match gap.kind {
                        GapKind::End => prop_assert!(at + n > len as u64),
                        GapKind::Zero => prop_assert!(matches!(image.chunk_at(gap.at, 1), Chunk::Zero(_))),
                        GapKind::Split => prop_assert!(matches!(image.chunk_at(gap.at, 1), Chunk::Held(_))),
                        // A write lands in a patch (fix round 2, C1): the
                        // slice stops at the first written word.
                        GapKind::Relocated => prop_assert_eq!(
                            sparse_image.first_patched(at as usize..(at + n) as usize),
                            Some(gap.at as usize)
                        ),
                        other => prop_assert!(false, "a sparse image answered {other:?}"),
                    }
                }
            }
        }

        /// Over a random copy-on-write memory — base regions (reached only
        /// through `read`), overlay pages (lent), holes — a module's walk is
        /// every byte as `read` answers it, and a byte `read` refuses comes
        /// out `Absent`, never `Zero`.
        #[test]
        fn a_memorys_walk_is_what_it_reads_and_its_holes_are_absent(
            base_pages in proptest::collection::vec((0u64..24, 1u64..4, any::<u8>()), 0..6),
            overlay_pages in proptest::collection::vec((0u64..24, any::<u8>()), 0..4),
            at in 0u64..0x19000,
            n in 0u64..0x8000,
        ) {
            const BASE: u64 = 0x10_0000;
            const PAGE: u64 = 0x1000;
            let mut owned = OwnedMemory::new();
            for &(page, count, seed) in &base_pages {
                let address = BASE + page * PAGE;
                if owned.map(address, (count * PAGE) as usize, Permission::READ).is_ok() {
                    let bytes: Vec<u8> = (0..count * PAGE).map(|i| seed ^ (i as u8)).collect();
                    owned.write_code(address, &bytes).unwrap();
                }
            }
            let base: Arc<dyn MemoryTrait + Send + Sync> = Arc::new(owned);
            let mut memory = CowMemory::new(base);
            for &(page, seed) in &overlay_pages {
                let address = BASE + page * PAGE;
                if memory.map(address, PAGE as usize, Permission::READ | Permission::WRITE).is_ok() {
                    memory.write_code(address, &vec![seed | 0x80; PAGE as usize]).unwrap();
                }
            }
            let module = ModuleBytes::new(&memory, BASE, 24 * PAGE);
            let end = at.saturating_add(n).min(24 * PAGE);
            let start = at.min(end);
            let expected: Vec<Option<u8>> = (start..end)
                .map(|rva| {
                    let mut byte = [0u8];
                    memory.read(BASE + rva, &mut byte).ok().map(|()| byte[0])
                })
                .collect();
            prop_assert_eq!(walked(&module, at, n), expected.clone());
            let mut buffer = vec![0u8; (end - start) as usize];
            match module.read_into(start, &mut buffer) {
                Ok(()) => prop_assert!(expected.iter().all(Option::is_some)),
                Err(gap) => {
                    prop_assert_eq!(gap.kind, GapKind::Absent);
                    prop_assert_eq!(expected[(gap.at - start) as usize], None);
                    prop_assert!(expected[..(gap.at - start) as usize].iter().all(Option::is_some));
                }
            }
        }
    }

    #[test]
    fn a_cancelled_walk_ends_with_one_refusal_and_hands_out_nothing_after() {
        let sparse_image = sparse(0x4000, &[(0x100, 0x100, 1), (0x100, 0x100, 2)], &[]);
        let image = Stored(&sparse_image);
        let asked = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = asked.clone();
        let probe: CancelProbe =
            Arc::new(move || counter.fetch_add(1, std::sync::atomic::Ordering::Relaxed) >= 2);
        let pieces: Vec<Result<Chunk<'_>, Cancelled>> =
            image.chunks_with(0, 0x4000, &probe).collect();
        assert_eq!(pieces.len(), 3, "{pieces:?}");
        assert!(pieces[..2].iter().all(Result::is_ok));
        assert_eq!(pieces[2], Err(Cancelled));
        let never: CancelProbe = Arc::new(|| false);
        let all: Vec<_> = image.chunks_with(0, 0x4000, &never).collect();
        assert_eq!(all.len(), image.chunks(0, 0x4000).count());
        assert!(all.iter().all(Result::is_ok));
    }

    /// A held run longer than [`CANCEL_CHUNK`] comes out of the cancellable
    /// walk in pieces of at most that, asked before each, and the pieces
    /// are the plain walk's bytes; the plain walk hands out the run whole.
    #[test]
    fn a_cancellable_walk_asks_at_least_once_a_cancel_chunk() {
        let len = 3 * CANCEL_CHUNK as usize + 5;
        let sparse_image = SparseImage::from_pieces(
            len + 0x1000,
            vec![(0x1000, (0..len).map(|i| (i % 251) as u8 | 1).collect())],
        );
        let image = Stored(&sparse_image);
        let asked = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = asked.clone();
        let probe: CancelProbe = Arc::new(move || {
            counter.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            false
        });
        let total = image.byte_len();
        let walked: Vec<Chunk<'_>> = image
            .chunks_with(0, total, &probe)
            .map(|piece| piece.expect("never cancelled"))
            .collect();
        let held: Vec<u64> = walked
            .iter()
            .filter(|c| matches!(c, Chunk::Held(_)))
            .map(Chunk::len)
            .collect();
        assert_eq!(held, vec![CANCEL_CHUNK, CANCEL_CHUNK, CANCEL_CHUNK, 5]);
        assert_eq!(
            asked.load(std::sync::atomic::Ordering::Relaxed),
            walked.len() + 1,
            "one ask a piece, and one that finds the walk's end"
        );
        let plain: Vec<u64> = image.chunks(0, total).map(|c| c.len()).collect();
        assert_eq!(plain, vec![0x1000, len as u64]);
        let flat = sparse_image.to_flat();
        let mut at = 0usize;
        for piece in &walked {
            if let Chunk::Held(bytes) = piece {
                assert_eq!(&bytes[..], &flat[at..at + bytes.len()]);
            }
            at += piece.len() as usize;
        }
        assert_eq!(at as u64, total);
    }

    /// A source that answers an empty chunk is a gap to `read_into`, never
    /// a piece to loop on (fix round 2, minor): the read ends with a
    /// `SliceGap` where the empty piece was, in bounded time.
    #[test]
    fn a_source_that_answers_nothing_ends_a_read_with_a_gap() {
        struct Empty;
        impl ByteSource for Empty {
            fn byte_len(&self) -> u64 {
                0x100
            }
            fn chunk_at(&self, at: u64, _max: u64) -> Chunk<'_> {
                if at < 0x10 {
                    Chunk::Held(Cow::Borrowed(&[7u8; 0x10][..(0x10 - at) as usize]))
                } else {
                    Chunk::Held(Cow::Borrowed(&[]))
                }
            }
        }
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut buffer = [0u8; 0x20];
            let read = Empty.read_into(0, &mut buffer);
            let _ = tx.send((read, buffer));
        });
        let (read, buffer) = rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("read_into on a source answering an empty chunk ends");
        assert_eq!(
            read,
            Err(SliceGap {
                at: 0x10,
                kind: GapKind::Absent
            })
        );
        assert_eq!(buffer[..0x10], [7u8; 0x10]);
    }

    /// An absent page of a memory that lends no region and answers no
    /// stretch costs a handful of reads, not one a byte (fix round 3, M1):
    /// 4,095 failed one-byte reads a page before.
    #[test]
    fn an_absent_page_costs_a_handful_of_reads() {
        struct SecondPage(std::sync::atomic::AtomicUsize);
        const BASE: u64 = 0x10_0000;
        impl MemoryTrait for SecondPage {
            fn find_region(&self, _addr: u64) -> Option<remu64::memory::MemoryRegionRef<'_>> {
                None
            }
            fn find_region_mut(
                &mut self,
                _addr: u64,
            ) -> Option<remu64::memory::MemoryRegionMut<'_>> {
                None
            }
            fn permissions(&self, _addr: u64) -> remu64::Result<Permission> {
                Ok(Permission::READ)
            }
            fn map(&mut self, _addr: u64, _size: usize, _perms: Permission) -> remu64::Result<()> {
                Ok(())
            }
            fn unmap(&mut self, _addr: u64, _size: usize) -> remu64::Result<()> {
                Ok(())
            }
            fn protect(
                &mut self,
                _addr: u64,
                _size: usize,
                _perms: Permission,
            ) -> remu64::Result<()> {
                Ok(())
            }
            fn read(&self, addr: u64, buf: &mut [u8]) -> remu64::Result<()> {
                self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                if addr < BASE + 0x1000 {
                    return Err(remu64::EmulatorError::UnmappedMemory {
                        address: addr,
                        size: buf.len(),
                        kind: remu64::AccessKind::Read,
                    });
                }
                buf.fill(0x5A);
                Ok(())
            }
        }
        let memory = SecondPage(std::sync::atomic::AtomicUsize::new(0));
        let module = ModuleBytes::new(&memory, BASE, 0x2000);
        assert_eq!(module.chunk_at(0, 0x2000), Chunk::Absent(0x1000));
        let reads = memory.0.load(std::sync::atomic::Ordering::Relaxed);
        assert!(reads <= 16, "{reads} reads for one absent page");
    }

    /// A memory that reads from the middle of a page and lends no region
    /// (fix round 2, minor): `ModuleBytes` names exactly the bytes before
    /// the first readable one absent, not the whole page.
    #[test]
    fn a_page_readable_from_its_middle_is_absent_only_before_it() {
        struct FromTheMiddle(Vec<u8>);
        const BASE: u64 = 0x10_0000;
        const FIRST: u64 = BASE + 0x800;
        impl MemoryTrait for FromTheMiddle {
            fn find_region(&self, _addr: u64) -> Option<remu64::memory::MemoryRegionRef<'_>> {
                None
            }
            fn find_region_mut(
                &mut self,
                _addr: u64,
            ) -> Option<remu64::memory::MemoryRegionMut<'_>> {
                None
            }
            fn permissions(&self, _addr: u64) -> remu64::Result<Permission> {
                Ok(Permission::READ)
            }
            fn map(&mut self, _addr: u64, _size: usize, _perms: Permission) -> remu64::Result<()> {
                Ok(())
            }
            fn unmap(&mut self, _addr: u64, _size: usize) -> remu64::Result<()> {
                Ok(())
            }
            fn protect(
                &mut self,
                _addr: u64,
                _size: usize,
                _perms: Permission,
            ) -> remu64::Result<()> {
                Ok(())
            }
            fn read(&self, addr: u64, buf: &mut [u8]) -> remu64::Result<()> {
                let end = FIRST + self.0.len() as u64;
                if addr < FIRST || addr + buf.len() as u64 > end {
                    return Err(remu64::EmulatorError::UnmappedMemory {
                        address: addr.max(FIRST.min(addr)),
                        size: buf.len(),
                        kind: remu64::AccessKind::Read,
                    });
                }
                let from = (addr - FIRST) as usize;
                buf.copy_from_slice(&self.0[from..from + buf.len()]);
                Ok(())
            }
        }
        let memory = FromTheMiddle(vec![0x5A; 0x1800]);
        let module = ModuleBytes::new(&memory, BASE, 0x2000);
        let states: Vec<(char, u64)> = module
            .chunks(0, 0x2000)
            .map(|chunk| {
                let state = match &chunk {
                    Chunk::Held(_) => 'h',
                    Chunk::Absent(_) => 'a',
                    _ => '?',
                };
                (state, chunk.len())
            })
            .collect();
        assert_eq!(states.first(), Some(&('a', 0x800)), "{states:?}");
        assert!(
            states[1..].iter().all(|&(state, _)| state == 'h'),
            "{states:?}"
        );
        assert_eq!(states.iter().map(|&(_, n)| n).sum::<u64>(), 0x2000);
    }

    #[test]
    fn a_slice_says_why_it_is_not_one() {
        // Two touching runs at 0x1000 and 0x1100, then zero fill.
        let sparse_image = sparse(0x3000, &[(0x1000, 0x100, 1), (0, 0x100, 2)], &[]);
        let image = Stored(&sparse_image);
        assert_eq!(image.slice(0x1000, 0x100).map(<[u8]>::len), Ok(0x100));
        assert_eq!(
            image.slice(0x10F0, 0x20),
            Err(SliceGap {
                at: 0x1100,
                kind: GapKind::Split
            })
        );
        assert_eq!(
            image.slice(0x11F0, 0x20),
            Err(SliceGap {
                at: 0x1200,
                kind: GapKind::Zero
            })
        );
        assert_eq!(
            image.slice(0x800, 0x10),
            Err(SliceGap {
                at: 0x800,
                kind: GapKind::Zero
            })
        );
        assert_eq!(
            image.slice(0x3000, 1),
            Err(SliceGap {
                at: 0x3000,
                kind: GapKind::End
            })
        );
    }

    /// An empty range is an empty slice up to and at the end, and `End`
    /// past it — as `read_into` of an empty buffer answers, and as
    /// `<[u8]>::get(at..at)` does (proptest, `len=1, at=2, n=0`).
    #[test]
    fn an_empty_range_past_the_end_is_the_end_in_both_doors() {
        let sparse_image = sparse(1, &[(0, 1, 7)], &[]);
        let image = Stored(&sparse_image);
        let past = SliceGap {
            at: 2,
            kind: GapKind::End,
        };
        assert_eq!(image.slice(1, 0), Ok(&[][..]));
        assert_eq!(image.read_into(1, &mut []), Ok(()));
        assert_eq!(image.slice(2, 0), Err(past));
        assert_eq!(image.read_into(2, &mut []), Err(past));
        assert_eq!(
            slice_by_chunks(&image, u64::MAX, 0),
            Err(SliceGap {
                at: u64::MAX,
                kind: GapKind::End
            })
        );
    }
}
