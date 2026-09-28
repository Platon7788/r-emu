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
//! * A few bytes at an RVA — [`read`](SparseImage::read) into a buffer, or
//!   [`read_u16`](SparseImage::read_u16) / [`read_u32`](SparseImage::read_u32) /
//!   [`read_u64`](SparseImage::read_u64).
//! * A bounded range as a slice — [`get`](SparseImage::get), borrowed when the
//!   range lies in one run of present bytes or wholly in zero fill of at most
//!   [`ZERO_CHUNK`] bytes, and assembled otherwise. The caller bounds the
//!   range; a range the file declares is read with one of the doors below.
//! * Everything present in a range, for a scan — [`runs`](SparseImage::runs),
//!   the present bytes in address order. Every byte a run does not cover is
//!   zero, so a scan for anything that is not zero skips it whole.
//! * The longest borrowed view at an RVA — [`chunk_at`](SparseImage::chunk_at),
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
use std::ops::Range;

/// The most zero bytes one borrowed view of zero fill spans: 64 KiB of
/// static zeros. [`SparseImage::get`] borrows a range wholly in zero fill up
/// to this size; [`SparseImage::chunk_at`] answers a view of zero fill at
/// most this long, and the next call continues it.
pub const ZERO_CHUNK: usize = 64 * 1024;

static ZEROS: [u8; ZERO_CHUNK] = [0; ZERO_CHUNK];

/// A run of present bytes: `bytes` at `rva`.
#[derive(Clone)]
struct Extent {
    rva: u32,
    bytes: Vec<u8>,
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
    pub(crate) fn from_pieces(len: usize, mut pieces: Vec<(u32, Vec<u8>)>) -> Self {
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

    /// How many bytes are stored: what this image costs, whatever its
    /// `SizeOfImage`.
    pub fn bytes_present(&self) -> usize {
        self.extents.iter().map(|e| e.bytes.len()).sum()
    }

    /// Every run of present bytes as `(rva, bytes)`, ascending. Every byte of
    /// the address space no run covers is zero. Two runs may touch; a scan
    /// that must see a pattern across the boundary of two runs asks
    /// [`get`](Self::get) for the bytes around it.
    pub fn extents(&self) -> impl Iterator<Item = (u32, &[u8])> + '_ {
        self.extents.iter().map(|e| (e.rva, e.bytes.as_slice()))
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
    pub fn chunk_at(&self, rva: usize) -> Option<&[u8]> {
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
    /// is present. `false`, and `into` untouched, when the range runs past
    /// the end of the address space.
    pub fn read(&self, rva: usize, into: &mut [u8]) -> bool {
        let Some(end) = rva.checked_add(into.len()).filter(|&end| end <= self.len) else {
            return false;
        };
        let mut at = rva;
        while at < end {
            let chunk = self.chunk_at(at).expect("inside the address space");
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
        if let Some(slice) = self.slice(range.clone()) {
            return Some(Cow::Borrowed(slice));
        }
        let mut bytes = vec![0u8; range.len()];
        self.read(range.start, &mut bytes);
        Some(Cow::Owned(bytes))
    }

    /// The bytes of `range` borrowed, never assembled: `Some` when the range
    /// lies inside one run of present bytes, or wholly in zero fill and at
    /// most [`ZERO_CHUNK`] bytes long (or is empty); `None` otherwise, and
    /// past the end. What a reader of a declared range asks first, reading
    /// it in pieces when this answers `None`.
    pub fn slice(&self, range: Range<usize>) -> Option<&[u8]> {
        if range.start > range.end || range.end > self.len {
            return None;
        }
        if range.is_empty() {
            return Some(&[]);
        }
        let chunk = self.chunk_at(range.start)?;
        chunk.get(..range.len())
    }

    /// The `N` bytes at `rva`, or `None` past the end.
    pub fn read_array<const N: usize>(&self, rva: usize) -> Option<[u8; N]> {
        let mut bytes = [0u8; N];
        self.read(rva, &mut bytes).then_some(bytes)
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
    /// new run. `false`, and nothing written, when the range runs past the
    /// end of the address space. Crate-private: the loader's relocations,
    /// its header rewrites, and `PeProcess`'s `/GS` cookie.
    pub(crate) fn write(&mut self, rva: usize, bytes: &[u8]) -> bool {
        let Some(end) = rva.checked_add(bytes.len()).filter(|&end| end <= self.len) else {
            return false;
        };
        if bytes.is_empty() {
            return true;
        }
        let index = self.first_ending_after(rva);
        if let Some(e) = self.extents.get_mut(index)
            && e.start() <= rva
            && end <= e.end()
        {
            let from = rva - e.start();
            e.bytes[from..from + bytes.len()].copy_from_slice(bytes);
            return true;
        }
        self.cover([(rva, end)]);
        let mut index = self.first_ending_after(rva);
        let mut at = rva;
        while at < end {
            let e = &mut self.extents[index];
            debug_assert!(e.start() <= at, "cover left {at:#x} in zero fill");
            let take = (e.end() - at).min(end - at);
            let from = at - e.start();
            e.bytes[from..from + take].copy_from_slice(&bytes[at - rva..at - rva + take]);
            at += take;
            index += 1;
        }
        true
    }

    /// Make every byte of `spans` (`(start, end)` ranges inside the address
    /// space) present, as zeros where it was zero fill, in one pass: the
    /// relocation walk covers every site it will write before it writes any,
    /// so a hostile table of many sites in zero fill costs one rebuild of
    /// the run list, not one insertion per site. Each new run is widened to
    /// eight-byte alignment (clipped to its neighbours and the end), so a
    /// scan of aligned words over it stays aligned: at most sixteen bytes a
    /// site, and a site is two bytes of `.reloc`.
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
        // Merge, then subtract the present runs.
        let mut merged: Vec<(usize, usize)> = Vec::new();
        for (start, end) in wanted {
            match merged.last_mut() {
                Some(last) if start <= last.1 => last.1 = last.1.max(end),
                _ => merged.push((start, end)),
            }
        }
        let mut gaps: Vec<(usize, usize)> = Vec::new();
        for (start, end) in merged {
            let mut at = start;
            for (rva, bytes) in self.runs(start..end) {
                if rva > at {
                    gaps.push((at, rva));
                }
                at = rva + bytes.len();
            }
            if at < end {
                gaps.push((at, end));
            }
        }
        if gaps.is_empty() {
            return;
        }
        self.extents
            .extend(gaps.into_iter().map(|(start, end)| Extent {
                rva: start as u32,
                bytes: vec![0u8; end - start],
            }));
        self.extents.sort_by_key(|e| e.rva);
    }

    /// Whether `range` lies inside one stored run — a read of it borrows,
    /// and a write of it stores in place.
    pub(crate) fn holds(&self, range: Range<usize>) -> bool {
        let index = self.first_ending_after(range.start);
        self.extents
            .get(index)
            .is_some_and(|e| e.start() <= range.start && range.end <= e.end())
    }

    /// The index of the first run that ends after `rva` — the run holding
    /// `rva`, or the first one above it.
    fn first_ending_after(&self, rva: usize) -> usize {
        self.extents.partition_point(|e| e.end() <= rva)
    }
}

impl PartialEq for SparseImage {
    fn eq(&self, other: &Self) -> bool {
        if self.len != other.len {
            return false;
        }
        let mut at = 0;
        while at < self.len {
            let (a, b) = (
                self.chunk_at(at).expect("inside"),
                other.chunk_at(at).expect("inside"),
            );
            let take = a.len().min(b.len());
            if a[..take] != b[..take] {
                return false;
            }
            at += take;
        }
        true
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
            assert!(sparse.read(rva, &mut buffer));
            assert_eq!(buffer, flat[rva..rva + len], "read at {rva:#x}+{len:#x}");
            assert_eq!(
                sparse.get(rva..rva + len).as_deref(),
                Some(&flat[rva..rva + len])
            );
        }
        let mut past = [0u8; 2];
        assert!(!sparse.read(0xffff, &mut past));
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
        while let Some(chunk) = sparse.chunk_at(at) {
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
