//! Where a byte of a process snapshot comes from (task ARCH-AUDIT-2a1): the
//! vocabulary every producer shares ([`Origin`]), the sets of origins a
//! question accepts ([`OriginSet`]), the producer's own edits
//! ([`ProducerEdit`]), and the per-module origin table the snapshot answers
//! from.
//!
//! # One rule, stated once
//!
//! A byte the producer captured is [`Origin::Captured`], unless it lies in a
//! range the producer declares it wrote itself ([`Origin::ProducerEdit`]).
//! An uncaptured byte inside a module whose file stands in for it (identity
//! and layout checked, relocated to the module's base) is:
//!
//! | where in the file | origin |
//! |---|---|
//! | a range the loader or the module's initialisation writes (2a0's [`LoaderWrittenKind`]) | `FileInitial(LoaderWritten(kind))` |
//! | raw data or zero fill of a section with `IMAGE_SCN_MEM_WRITE` | `FileInitial(Writable)` |
//! | raw data of a section without it, or the headers | `FileInferred` |
//! | zero fill of a section without it (and the header page past `SizeOfHeaders`) | `ZeroFill` |
//! | address space no section's page-rounded size claims (the tail, the slack) | `Reserved` |
//!
//! A loader-written range wins over the section's writability: the cookie
//! in `.data` is `FileInitial(LoaderWritten(SecurityCookie))`, which says
//! more than `FileInitial(Writable)`. Base-relocation sites are not
//! loader-written: rdex relocates the file to the module's base, so a
//! relocated pointer in `.rdata` is `FileInferred` (VectRE's amendment 3,
//! 2026-10-16). Without a file that stands in, an uncaptured module byte is
//! [`Origin::NoFile`].
//!
//! The table is computed once per module, from the file's chunks, its
//! sections and `loader_written_ranges`, as sorted RVA spans; an origin is
//! asked per chunk, by binary search, never per byte. The producer's edits
//! are not in it: a byte of an edit is `ProducerEdit` only where the producer
//! captured it, and an uncaptured one is whatever the file (or no file)
//! makes it, with a `PE0278` note that the edit was declared and not captured
//! (review 2a1 A I1).

use std::fmt;

use crate::byte_source::{ByteSource, Chunk};
use crate::cancel::{Cancelled, Checkpoint};
use crate::loader_written::loader_written_ranges_with;
pub use crate::loader_written::{LoadConfigSlot, LoaderWrittenKind};
use crate::pe_image::PeImage;

/// Where the snapshot's byte at an address comes from. One vocabulary for
/// every producer, generalised from the data map's `ValueOrigin` (the
/// ruling of 2026-10-13: a file byte is never current, only inferred).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub enum Origin {
    // ---- bytes exist ----
    /// The producer captured it from the process.
    Captured,
    /// The module's identity- and layout-checked file, relocated to the
    /// module's base: a section the file maps without write access (or the
    /// headers), outside every loader-written range. Very likely what the
    /// process held, but not observed.
    FileInferred,
    /// The file's value where the process or the loader is known to write:
    /// what the module started with, not what the process held.
    FileInitial(InitialKind),
    /// A non-writable section's zero fill past its raw data, not captured.
    /// Inferred like `FileInferred`. A **writable** section's zero fill is
    /// `FileInitial(Writable)`.
    ZeroFill,
    /// Bytes the producer wrote into the module (a dumper's header edits).
    /// Never the process's, never the file's.
    ProducerEdit(ProducerEditKind),
    // ---- no bytes ----
    /// The memory map says the process had committed memory here, and no
    /// source gives it: a page the capture skipped outside every module.
    NotCaptured,
    /// Inside a module, a byte no file can stand in for, because the module
    /// has no usable file. Why not is in the module's file outcome: no
    /// file, refused, or set aside by layout.
    NoFile,
    /// `ProcessSnapshot::origin_at_if_searched` only: the module's search has
    /// not run, so whether a file stands in is not known yet.
    FileNotSearchedYet,
    /// Address space with no bytes to have: a module's tail past its last
    /// section and a section's slack past its page (2a0: reserved,
    /// unreadable), or a memory-map row that is `MEM_RESERVE`.
    Reserved,
    /// The memory map says `MEM_FREE`.
    Free,
    /// No memory map, no capture, no module: nothing says what is here.
    Unknown,
    /// A byte the producer edited, served as its original, which the
    /// producer's own evidence gives (task ARCH-AUDIT-2a2): a vex0r v1
    /// module's `SizeOfImage` (the appended `.idata2` section's RVA) and
    /// `NumberOfSections` (one fewer). Bytes exist; accepted by
    /// [`OriginSet::IMAGE_STATIC`] and [`OriginSet::IMAGE`], never by
    /// [`OriginSet::CURRENT`]: the process held the producer's value.
    Restored(ProducerEditKind),
}

impl Origin {
    /// Whether bytes exist at an address of this origin (the first five
    /// variants and [`Origin::Restored`]), whether or not a set accepts them.
    pub fn has_bytes(self) -> bool {
        matches!(
            self,
            Origin::Captured
                | Origin::FileInferred
                | Origin::FileInitial(_)
                | Origin::ZeroFill
                | Origin::ProducerEdit(_)
                | Origin::Restored(_)
        )
    }
}

impl fmt::Display for Origin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Origin::Captured => f.write_str("captured"),
            Origin::FileInferred => f.write_str("inferred from the file"),
            Origin::FileInitial(InitialKind::Writable) => {
                f.write_str("the file's initial value of a writable section")
            }
            Origin::FileInitial(InitialKind::LoaderWritten(kind)) => write!(
                f,
                "the file's initial value of a range the loader writes ({})",
                kind.name()
            ),
            Origin::ZeroFill => f.write_str("a read-only section's zero fill"),
            Origin::ProducerEdit(kind) => write!(f, "written by the producer ({kind:?})"),
            Origin::NotCaptured => f.write_str("committed, not captured"),
            Origin::NoFile => f.write_str("inside a module no file stands in for"),
            Origin::FileNotSearchedYet => f.write_str("the module's file is not searched yet"),
            Origin::Reserved => f.write_str("reserved, no bytes"),
            Origin::Free => f.write_str("free"),
            Origin::Unknown => f.write_str("unknown"),
            Origin::Restored(kind) => write!(
                f,
                "edited by the producer, served as the original its evidence gives ({kind:?})"
            ),
        }
    }
}

/// Why a file's value is only the initial one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub enum InitialKind {
    /// A section the file marks writable (`.data`, `.bss`, a writable
    /// `.tls`), raw or zero fill. 2a0 measured 1.4% to 5.1% of such bytes
    /// differing live.
    Writable,
    /// A range the loader, or the module's own initialisation, writes:
    /// 2a0's [`LoaderWrittenKind`] (IAT, delay IAT, a load-config pointer
    /// such as `__guard_dispatch_icall_fptr`, the cookie, TLS index, DVRT
    /// rel32, `Wow64Transition`, `.mrdata`).
    LoaderWritten(LoaderWrittenKind),
}

/// The run of one origin: `[start, end)` holds `origin`, and `module` is
/// the base of the module the run lies in, if any. `end` is never past the
/// next change of origin, so a walk by spans covers an address range in
/// O(spans).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub struct OriginSpan {
    /// The first address of the run.
    pub start: u64,
    /// One past its last address.
    pub end: u64,
    /// What every byte of the run is.
    pub origin: Origin,
    /// The base of the module the run lies in, if any.
    pub module: Option<u64>,
}

/// The byte-bearing classes an [`OriginSet`] is made of. Each
/// `FileInitial` kind belongs to one of the two `FileInitial*` classes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub enum OriginClass {
    /// [`Origin::FileInferred`].
    FileInferred,
    /// [`Origin::ZeroFill`].
    ZeroFill,
    /// [`Origin::FileInitial`] of [`InitialKind::Writable`].
    FileInitialWritable,
    /// [`Origin::FileInitial`] of [`InitialKind::LoaderWritten`].
    FileInitialLoaderWritten,
    /// [`Origin::ProducerEdit`].
    ProducerEdit,
    /// [`Origin::Restored`] (task ARCH-AUDIT-2a2).
    Restored,
}

impl OriginClass {
    const fn bit(self) -> u8 {
        match self {
            OriginClass::FileInferred => 1,
            OriginClass::ZeroFill => 2,
            OriginClass::FileInitialWritable => 4,
            OriginClass::FileInitialLoaderWritten => 8,
            OriginClass::ProducerEdit => 16,
            OriginClass::Restored => 32,
        }
    }
}

/// The origins a memory accepts. Every set includes `Captured`: a captured
/// byte wins over every other source of the same address, so a set without
/// it would mean "the file instead of what the process held" there, which
/// is a different question (a static file read). Built from a preset and
/// [`with`](Self::with), so a set cannot leave `Captured` out.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct OriginSet {
    /// [`OriginClass::bit`]s; `Captured` is implicit.
    classes: u8,
}

impl OriginSet {
    /// "What the process held": captured bytes only.
    pub const CURRENT: OriginSet = OriginSet { classes: 0 };
    /// "What the module is, with nothing the process or loader changed":
    /// `CURRENT` + `FileInferred` + `ZeroFill` + `Restored(_)` (a producer's
    /// edit served as the original its evidence gives, task ARCH-AUDIT-2a2;
    /// no snapshot of the minidump or pieces producers holds one). Also the
    /// set emulation of a Normal dump wants for code.
    pub const IMAGE_STATIC: OriginSet = OriginSet::CURRENT
        .with(OriginClass::FileInferred)
        .with(OriginClass::ZeroFill)
        .with(OriginClass::Restored);
    /// "What the module is": `IMAGE_STATIC` + `FileInitial(_)` +
    /// `ProducerEdit(_)`, the origin visible through `origin_at`. Function
    /// recovery, RTTI, pointer tables, the static data map.
    pub const IMAGE: OriginSet = OriginSet::IMAGE_STATIC
        .with(OriginClass::FileInitialWritable)
        .with(OriginClass::FileInitialLoaderWritten)
        .with(OriginClass::ProducerEdit);

    /// This set with `class` added.
    pub const fn with(self, class: OriginClass) -> OriginSet {
        OriginSet {
            classes: self.classes | class.bit(),
        }
    }

    /// Whether any byte this set accepts can come from a module's file. A set
    /// that accepts none has no reason to look for one.
    pub(crate) fn reads_files(self) -> bool {
        let files = OriginClass::FileInferred.bit()
            | OriginClass::ZeroFill.bit()
            | OriginClass::FileInitialWritable.bit()
            | OriginClass::FileInitialLoaderWritten.bit();
        self.classes & files != 0
    }

    /// Whether a byte of `origin` is answered by a memory of this set.
    pub fn accepts(self, origin: Origin) -> bool {
        let class = match origin {
            Origin::Captured => return true,
            Origin::FileInferred => OriginClass::FileInferred,
            Origin::ZeroFill => OriginClass::ZeroFill,
            Origin::FileInitial(InitialKind::Writable) => OriginClass::FileInitialWritable,
            Origin::FileInitial(InitialKind::LoaderWritten(_)) => {
                OriginClass::FileInitialLoaderWritten
            }
            Origin::ProducerEdit(_) => OriginClass::ProducerEdit,
            Origin::Restored(_) => OriginClass::Restored,
            _ => return false,
        };
        self.classes & class.bit() != 0
    }
}

/// A range of a module's address space that the producer wrote, not the
/// process.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub struct ProducerEdit {
    /// Where the edit starts, as an RVA of the module.
    pub rva: u32,
    /// How many bytes it covers.
    pub len: u32,
    /// What the producer changed.
    pub kind: ProducerEditKind,
}

impl ProducerEdit {
    /// `len` bytes at `rva` the producer wrote, of `kind`.
    pub fn new(rva: u32, len: u32, kind: ProducerEditKind) -> Self {
        ProducerEdit { rva, len, kind }
    }
}

/// What a producer changed in a module it wrote out.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub enum ProducerEditKind {
    /// `OptionalHeader.ImageBase` rewritten to the load base (v1 always; v2
    /// `header_changes: ["image_base"]`).
    ImageBase,
    /// `SizeOfImage` raised to cover an appended section.
    SizeOfImage,
    /// `NumberOfSections` and the section-table entry of an appended section
    /// (`.idata2`).
    AppendedSectionHeader,
    /// An import-directory slot pointed at the rebuilt imports.
    ImportDirectory,
    /// `PointerToRawData`/`SizeOfRawData` rewritten so the file reads as
    /// memory layout.
    SectionRawOffsets,
    /// `AddressOfEntryPoint` rewritten.
    EntryPoint,
    /// `OptionalHeader.CheckSum` rewritten (vex0r v1 always; v2
    /// `header_changes: ["checksum"]`; task ARCH-AUDIT-2a2).
    Checksum,
    /// Data directory 12 (the IAT) rewritten (v2 `iat_directory`).
    IatDirectory,
    /// Data directory 13 (delay imports) rewritten or zeroed.
    DelayImportDirectory,
    /// Data directory 4 (the security directory) rewritten or zeroed (v2
    /// `security_table`).
    SecurityDirectory,
}

// ---------------------------------------------------------------------------
// The per-module table
// ---------------------------------------------------------------------------

/// `IMAGE_SCN_MEM_WRITE`.
const IMAGE_SCN_MEM_WRITE: u32 = 0x8000_0000;

/// One module's origins for its uncaptured bytes, as sorted RVA spans that
/// cover `[0, size)` without a gap: `(start, end, origin)`. The file's (or no
/// file's) origins only: a producer's edit is the snapshot's to answer over
/// its captured ranges (review 2a1 A I1), because an edit that was not
/// captured has no bytes to serve as the producer's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct OriginTable {
    spans: Vec<(u32, u32, Origin)>,
}

/// Why [`OriginTable::with_file`] built no table.
#[derive(Debug)]
pub(crate) enum TableRefusal {
    /// The caller's cancel probe answered `true`.
    Cancelled(Cancelled),
    /// The ranges the loader writes cannot be derived from the file.
    Underivable(anyhow::Error),
}

impl OriginTable {
    /// The table of a module of `size` bytes with **no** file standing in:
    /// every byte `fill` (`NoFile`).
    pub(crate) fn without_file(size: u32, fill: Origin) -> Self {
        OriginTable {
            spans: if size == 0 {
                Vec::new()
            } else {
                vec![(0, size, fill)]
            },
        }
    }

    /// The table of a module of `size` bytes whose file `image` (identity
    /// and layout checked, relocated to the module's base) stands in for
    /// its uncaptured bytes. `Underivable` when the ranges the loader writes
    /// cannot be derived from the file (then no file byte can be told
    /// inferred from initial); `Cancelled` when `checkpoint`'s probe asked.
    ///
    /// Built in one pass per layer (review 2a1 A I9): the file's chunks in
    /// order, the writable sections over them, then the loader's ranges,
    /// sorted and disjoint, laid down in one merge with the spans: O((R + S)
    /// log R) for R ranges and S spans. The ranges themselves are held to
    /// `MAX_LOADER_WRITTEN_RANGES` by [`loader_written_ranges_with`].
    pub(crate) fn with_file(
        image: &PeImage,
        size: u32,
        checkpoint: &Checkpoint<'_>,
    ) -> Result<Self, TableRefusal> {
        let written = loader_written_ranges_with(image, checkpoint).map_err(|error| {
            if crate::cancel::is_cancelled(&error) {
                TableRefusal::Cancelled(Cancelled)
            } else {
                TableRefusal::Underivable(error)
            }
        })?;
        let mut stride = checkpoint.stride(4096);
        // The file's chunks, in order: bytes, zero fill, no bytes. A chunk
        // the file does not hold (raw data past its end, `Truncated`; a page
        // no source holds, `Absent`) bears no bytes (review 2a1 A M8).
        let mut spans: Vec<(u32, u32, Origin)> = Vec::new();
        let len = image.byte_len().min(u64::from(size));
        let mut at = 0u64;
        while at < len {
            if stride.tick() {
                return Err(TableRefusal::Cancelled(Cancelled));
            }
            let chunk = image.chunk_at(at, len - at);
            let n = chunk.len().max(1).min(len - at);
            let origin = match chunk {
                Chunk::Held(_) => Origin::FileInferred,
                Chunk::Zero(_) => Origin::ZeroFill,
                Chunk::Truncated(_) | Chunk::Absent(_) => Origin::NoFile,
                _ => Origin::Reserved,
            };
            push_merged(&mut spans, (at as u32, (at + n) as u32, origin));
            at += n;
        }
        if (len as u32) < size {
            push_merged(&mut spans, (len as u32, size, Origin::Reserved));
        }
        let mut painter = Painter { spans };
        // A writable section's bytes and zero fill are its initial values.
        for section in image.sections() {
            if section.characteristics & IMAGE_SCN_MEM_WRITE == 0 {
                continue;
            }
            let to = section.rva.saturating_add(section.mapped_size);
            painter.paint(section.rva, to, |origin| match origin {
                Origin::FileInferred | Origin::ZeroFill => {
                    Some(Origin::FileInitial(InitialKind::Writable))
                }
                _ => None,
            });
        }
        // The loader's ranges, over bytes the file has; the first to start
        // keeps a byte two ranges share (2a0's classifier's rule).
        let mut written = written;
        written.sort_by_key(|range| (range.rva, range.kind));
        let mut disjoint: Vec<(u32, u32, LoaderWrittenKind)> = Vec::new();
        for range in written {
            if stride.tick() {
                return Err(TableRefusal::Cancelled(Cancelled));
            }
            let from = disjoint
                .last()
                .map_or(range.rva, |&(_, end, _)| range.rva.max(end));
            let to = range.rva.saturating_add(range.len);
            if from >= to {
                continue;
            }
            // Neighbours of one kind (an IAT's slots) paint as one range.
            match disjoint.last_mut() {
                Some(last) if last.1 == from && last.2 == range.kind => last.1 = to,
                _ => disjoint.push((from, to, range.kind)),
            }
        }
        painter.paint_sorted(&disjoint, |origin, kind| {
            origin
                .has_bytes()
                .then_some(Origin::FileInitial(InitialKind::LoaderWritten(kind)))
        });
        Ok(OriginTable {
            spans: painter.finish(),
        })
    }

    /// The span holding `rva`: `(start, end, origin)`, or `None` past the
    /// module's end.
    pub(crate) fn span_at(&self, rva: u32) -> Option<(u32, u32, Origin)> {
        let index = self
            .spans
            .partition_point(|&(start, _, _)| start <= rva)
            .checked_sub(1)?;
        let span = self.spans[index];
        (rva < span.1).then_some(span)
    }

    /// The spans, sorted, covering the module.
    #[cfg(test)]
    pub(crate) fn spans(&self) -> &[(u32, u32, Origin)] {
        &self.spans
    }
}

/// `span` appended to `spans`, merged into the last one when it continues it
/// with the same origin.
fn push_merged(spans: &mut Vec<(u32, u32, Origin)>, span: (u32, u32, Origin)) {
    if span.0 >= span.1 {
        return;
    }
    match spans.last_mut() {
        Some(last) if last.2 == span.2 && last.1 == span.0 => last.1 = span.1,
        _ => spans.push(span),
    }
}

/// Paints origins over `[0, size)`: a sorted, gapless list of spans.
struct Painter {
    spans: Vec<(u32, u32, Origin)>,
}

impl Painter {
    /// Over `[from, to)`, replace each span's origin by `f(origin)` where it
    /// answers `Some`. One pass over the spans: for the few ranges a layer
    /// has one of per section.
    fn paint(&mut self, from: u32, to: u32, f: impl Fn(Origin) -> Option<Origin>) {
        self.paint_sorted(&[(from, to, ())], |origin, ()| f(origin));
    }

    /// Over each of `ranges` — sorted by start and disjoint — replace each
    /// span's origin by `f(origin, value)` where it answers `Some`: one merge
    /// of the spans with the ranges, O(spans + ranges).
    fn paint_sorted<T: Copy>(
        &mut self,
        ranges: &[(u32, u32, T)],
        f: impl Fn(Origin, T) -> Option<Origin>,
    ) {
        let mut out: Vec<(u32, u32, Origin)> = Vec::new();
        let mut next = 0usize;
        for &(start, stop, origin) in &self.spans {
            let mut at = start;
            // Skip the ranges that end before this span.
            while next < ranges.len() && ranges[next].1 <= at {
                next += 1;
            }
            let mut index = next;
            while at < stop {
                match ranges.get(index) {
                    Some(&(from, to, value)) if from < stop => {
                        if at < from {
                            push_merged(&mut out, (at, from, origin));
                            at = from;
                        }
                        let end = to.min(stop);
                        if at < end {
                            push_merged(&mut out, (at, end, f(origin, value).unwrap_or(origin)));
                            at = end;
                        }
                        if to <= stop {
                            index += 1;
                        }
                    }
                    _ => {
                        push_merged(&mut out, (at, stop, origin));
                        at = stop;
                    }
                }
            }
            next = index;
        }
        self.spans = out;
    }

    /// The spans with neighbours of one origin merged.
    fn finish(self) -> Vec<(u32, u32, Origin)> {
        let mut merged: Vec<(u32, u32, Origin)> = Vec::new();
        for span in self.spans {
            push_merged(&mut merged, span);
        }
        merged
    }
}

#[cfg(test)]
mod tests;
