//! One source of a module's bytes and header facts for a reader, whatever
//! holds the module, and one rule for the bytes nobody holds (task
//! ARCH-AUDIT-3a).
//!
//! Until this task each reader with a file door and a memory door had two
//! bodies, and each reached its bytes through its own private abstraction:
//! the file body through [`SparseImage::copy_into`](crate::sparse_image::SparseImage),
//! which zero-fills every byte it does not store, and the memory body
//! through `MemoryTrait::read`, which refuses a byte it does not hold. A
//! [`PeImage`] read back out of a dump keeps the ranges it could not read,
//! but only [`ByteSource::chunk_at`] consulted them, so a file body over such
//! an image read an uncaptured table as zeros (defect D3). A reader ported
//! here has **one body**, generic over a [`ModuleSource`], and reads every
//! byte through [`read_rva`].
//!
//! # The sources
//!
//! * [`PeImage`] — a loaded file, or a module read back out of memory.
//! * [`MappedModule`] — a module mapped at a base in a memory: the headers
//!   [`mapped_headers`] walks, and the bytes through [`ModuleBytes`]. It is
//!   **lazy**: building one reads the headers and nothing else; a byte is
//!   read when a reader asks for it, the `Machine` field and the section
//!   table when a reader asks for them.
//! * [`MemoryBytes`] — the bytes of a [`MappedModule`] without its headers,
//!   for a caller that has already walked them (the `RtlLookupFunctionEntry`
//!   shim keeps the `.pdata` slot beside the entries).
//!
//! # Why a trait and generic bodies (the design, argued)
//!
//! Three shapes were weighed against the task's criteria — lazy for memory,
//! no new dynamic dispatch per small read on a hot loop unless measured, the
//! layer guard green, crate-private:
//!
//! * **A generic trait** (this): `fn body<S: ModuleSource + ?Sized>(source: &S)`,
//!   monomorphised once per source. Each read is a static call; the memory
//!   source pays the `dyn MemoryTrait` call it paid before, the file source
//!   pays nothing new. Open: item 2's dump view (captured pages first, then
//!   the identity-checked file) is a third `impl` in its own module, which
//!   may sit in a higher layer and implement this trait downward.
//! * **A closed enum** of `File(&PeImage)` / `Memory(MappedModule)`, matched
//!   per read: one non-generic body and a well-predicted branch, but closed —
//!   the third source would have to be a variant here, naming a type of a
//!   higher layer (an upward reference the layer guard refuses) or hiding
//!   behind a `Box<dyn>` variant, which is the third shape.
//! * **`&dyn ModuleSource`**: one body compiled once, and a virtual call per
//!   `chunk_at` — on the file side a new one per entry read where there was
//!   none (`SparseImage::copy_into` is a direct call), which the task asks to
//!   measure before taking, for no gain over the first shape.
//!
//! # The read rule for holes ([`read_rva`])
//!
//! Every byte a reader reads goes through one function, which answers per
//! [`Chunk`] state:
//!
//! * `Held` and `Zero` are bytes.
//! * `Absent` is **never zeros**: the read stops with a [`Hole`] the reader
//!   turns into its refusal, or into a `NotRead`-style entry where it has
//!   one (`DebugPayload::NotRead`). The hole carries the memory's own
//!   sentence for a memory source — the `MemoryTrait::read` error over the
//!   range the reader asked for, as the memory body printed it before — and
//!   the ranges an image was read back without, for a [`PeImage`].
//! * `Unmapped` — a loaded file's address space no section's page-rounded
//!   size and no header page claims: past the last section, and the part of
//!   an extent past its page under a `SectionAlignment` above a page — is a
//!   [`HoleKind::Unmapped`] hole (task ARCH-AUDIT-2a0 fix round 1). The host
//!   leaves that space reserved and unreadable (`loaded_image_host_oracle.rs`,
//!   all three processes), so a file standing in for the module has no byte
//!   there either: not `Absent`, which says a source could have held the
//!   byte and did not (a page a dump did not capture), and not zeros, which
//!   is what it read as until then, with a taint.
//! * `Truncated` (raw data past the end of a short file) keeps the file
//!   body's old answer: zeros, with the read marked [`Read::zero_filled`] —
//!   the taint a reader with a channel for it reports, and which the image's
//!   own `PE0016` already names. A memory source never answers it.
//! * A range above the top of the address space at the source's base is a
//!   [`HoleKind::AboveBase`] hole, and one past the source's end a
//!   [`HoleKind::End`] hole; a reader bounds its ranges by `SizeOfImage`
//!   before it reads, so the second is a defect guard.
//!
//! # The slot rule ([`ModuleSource::directory`])
//!
//! Data directory `index` is present when `index` is below
//! `NumberOfRvaAndSizes` (capped at the format's sixteen, as the loader caps
//! it) and **both** its RVA and its size are non-zero; it is then
//! `(rva, size)` exactly as the slot holds them, unbounded — each reader
//! bounds what it reads by its own rules. That was already the rule of both
//! doors of the readers ported here (the file through
//! [`PeImage::data_directory`], the memory through `directory_slot` followed
//! by a `rva == 0 || size == 0` test in each reader); it is now written
//! once. The one place the two sources can still answer differently is by
//! design: a slot a [`DirectoryPolicy::Lenient`](crate::pe_image::DirectoryPolicy)
//! load dropped is `None` from the image and the file's numbers from the
//! header page in memory (`pe_image::mapped_data_directory`, fix round 1 of
//! task 1, L5).

use std::borrow::Cow;

use anyhow::{Context, Result, anyhow};
use remu64::Permission;
use remu64::memory::MemoryTrait;

use crate::byte_source::{ByteSource, Chunk, Chunks, ModuleBytes, SliceGap};
use crate::pe_image::{MappedHeaders, PeImage, directory_slot, mapped_headers};

/// `IMAGE_NUMBEROF_DIRECTORY_ENTRIES`: the loader reads no slot past it.
const DIRECTORY_SLOTS: usize = 16;

/// The bytes of a module, RVA-indexed, with what a reader needs to name a
/// refusal: the base, the module's name in a sentence, and the source's own
/// account of a byte it does not hold.
pub(crate) trait RvaBytes: ByteSource {
    /// Where the module is mapped (a file image's load base).
    fn base(&self) -> u64;

    /// How a refusal names the module: `this image` for a [`PeImage`], `the
    /// module mapped at 0x…` for a memory — the text the two bodies printed.
    fn who(&self) -> Cow<'_, str>;

    /// The source's sentence for the `len` bytes at `rva` it could not hand
    /// out, `absent` being the first byte of them it does not hold.
    fn hole_reason(&self, rva: u32, len: usize, absent: u64) -> String;

    /// The address a memory source read at, for a reader whose sentence
    /// names it; `None` for an image.
    fn address_of(&self, rva: u32) -> Option<u64>;

    /// Where the zero fill that begins at `at` ends — bytes [`read_rva`]
    /// reads as zeros without the source holding them — when the source can
    /// say so without reading; `None` when `at` is not zero fill or the
    /// source cannot tell. For a reader that skips work over zero fill
    /// (`pe_exports`' name runs, task R25.4), never for what a byte is:
    /// that is [`read_rva`]'s. Task ARCH-AUDIT-3b: a memory may lend a
    /// region over its zero fill (an [`ImageMemory`](crate::pe_image::ImageMemory)
    /// does), which [`ByteSource::chunk_at`] answers `Held`; this asks the
    /// memory's own [`MemoryTrait::stretch_at`], as the export walk did
    /// before it was ported. The default walks [`ByteSource::chunk_at`].
    fn zero_fill_end(&self, at: u64) -> Option<u64> {
        match self.chunk_at(at, u64::MAX) {
            Chunk::Zero(n) | Chunk::Truncated(n) => Some(at + n),
            _ => None,
        }
    }
}

/// [`RvaBytes`] plus the header facts every reader needs — see the module
/// documentation for the design and the slot rule.
pub(crate) trait ModuleSource: RvaBytes {
    /// `SizeOfImage`.
    fn size_of_image(&self) -> u32;

    /// Whether the optional header is PE32+.
    fn is_pe32_plus(&self) -> bool;

    /// `IMAGE_FILE_HEADER.Machine`. Read on demand from a memory, so a
    /// failure is the header refusal it would be. `pe_exception` reads
    /// `.pdata` only for AMD64 (fix round 1).
    fn machine(&self) -> Result<u16>;

    /// Data directory `index` by the slot rule (module documentation).
    fn directory(&self, index: usize) -> Result<Option<(u32, u32)>>;

    /// The RVA of data directory `index` when the slot is present (below
    /// `NumberOfRvaAndSizes`, capped at sixteen) and its RVA is non-zero,
    /// **whatever its size** — the loader's rule for the import and
    /// delay-import directories, whose descriptor chains it walks by RVA to
    /// their null terminator without reading the size (task ARCH-AUDIT-3b).
    /// A reader that bounds what it reads by the size uses
    /// [`directory`](Self::directory).
    fn directory_rva(&self, index: usize) -> Result<Option<u32>>;

    /// The section table, in header order. Read on demand from a memory.
    fn sections(&self) -> Result<Cow<'_, [ModuleSection]>>;

    /// `AddressOfEntryPoint`; zero when the image declares none (task
    /// ARCH-AUDIT-3d: the pointer-table scan takes the entry point as a
    /// function start, and read it through a second header walk before).
    fn entry_rva(&self) -> u32;

    /// `f` over the module as a [`MemoryTrait`] that refuses every byte the
    /// source does not hold — for a reader below this one that takes a
    /// memory (the unwinder's `chain_parent`, task ARCH-AUDIT-3d). A memory
    /// source hands its own memory; an image hands [`ChunkMemory`] over
    /// itself, where `PeImage::as_memory` reads an absent byte as zero —
    /// the default, for any source that is not a memory.
    fn with_memory<R>(&self, f: impl FnOnce(&dyn MemoryTrait) -> R) -> R {
        f(&ChunkMemory { source: self })
    }
}

/// One section header, as both sources state it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ModuleSection {
    /// The 8-byte name with its NUL padding stripped.
    pub name: String,
    /// `VirtualAddress`.
    pub rva: u32,
    /// `VirtualSize`, as declared.
    pub virtual_size: u32,
    /// `SizeOfRawData`, as declared.
    pub raw_size: u32,
    /// The extent the loader maps ([`loader_extent`]).
    pub mapped_size: u32,
    /// `Characteristics`.
    pub characteristics: u32,
}

/// The extent the loader maps for a section: `VirtualSize` (or, when it is
/// zero, `SizeOfRawData`) rounded up to `SectionAlignment`, and never past
/// `SizeOfImage` — `PeImage`'s `mapped_size`, so both sources state one
/// extent (task ARCH-AUDIT-3d; type recovery's memory door took the larger
/// of the two sizes rounded to a page before).
pub(crate) fn loader_extent(
    rva: u32,
    virtual_size: u32,
    raw_size: u32,
    section_alignment: u32,
    size_of_image: u32,
) -> u32 {
    let declared = if virtual_size == 0 {
        raw_size
    } else {
        virtual_size
    };
    declared
        .checked_next_multiple_of(section_alignment.max(1))
        .unwrap_or(u32::MAX)
        .min(size_of_image.saturating_sub(rva))
}

/// What [`read_rva`] could not hand out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HoleKind {
    /// A byte no source holds: a page a dump did not capture, a page a
    /// memory maps without read access.
    Absent,
    /// `base + rva` is above the top of the address space.
    AboveBase,
    /// The range runs past the end of the source.
    End,
    /// Address space of a loaded file the host maps nothing in (fix
    /// round 1 of task ARCH-AUDIT-2a0).
    Unmapped,
}

/// A range [`read_rva`] stopped in, and the source's sentence for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Hole {
    /// What is there.
    pub kind: HoleKind,
    /// The source's own sentence: for a memory, its `read` error over the
    /// range the reader asked for.
    pub reason: String,
}

/// What [`read_rva`] read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct Read {
    /// Some of the bytes are `Truncated` and were read as the zeros the file
    /// body always read them as: the `PE0016` taint.
    pub zero_filled: bool,
}

/// The one read rule (module documentation): `into.len()` bytes at `rva`.
pub(crate) fn read_rva<S: RvaBytes + ?Sized>(
    source: &S,
    rva: u32,
    into: &mut [u8],
) -> std::result::Result<Read, Hole> {
    let len = into.len() as u64;
    if source.base().checked_add(u64::from(rva)).is_none() {
        return Err(Hole {
            kind: HoleKind::AboveBase,
            reason: format!(
                "RVA {rva:#x} does not fit above the base {:#x}",
                source.base()
            ),
        });
    }
    let start = u64::from(rva);
    if start + len > source.byte_len() {
        return Err(Hole {
            kind: HoleKind::End,
            reason: format!(
                "{len:#x} bytes at RVA {rva:#x} run past the {:#x} bytes the source spans",
                source.byte_len()
            ),
        });
    }
    let mut read = Read::default();
    let mut done = 0usize;
    for chunk in Chunks::new(source, start, len) {
        let n = chunk.len() as usize;
        let to = &mut into[done..done + n];
        match chunk {
            Chunk::Held(bytes) => to.copy_from_slice(&bytes),
            Chunk::Zero(_) => to.fill(0),
            Chunk::Truncated(_) => {
                to.fill(0);
                read.zero_filled = true;
            }
            // Address space the host maps nothing in: a fault there, so a
            // refusal here (task ARCH-AUDIT-2a0 fix round 1).
            Chunk::Unmapped(n) => return Err(unmapped_hole(source, start + done as u64, n)),
            // `Absent`, and any state a later source measures: bytes this
            // read does not have.
            _ => {
                return Err(Hole {
                    kind: HoleKind::Absent,
                    reason: source.hole_reason(rva, into.len(), start + done as u64),
                });
            }
        }
        done += n;
    }
    Ok(read)
}

/// The hole [`read_rva`] answers for `n` bytes at `at` that are
/// [`Chunk::Unmapped`]: address space of a loaded file the host maps nothing
/// in (task ARCH-AUDIT-2a0 fix round 1).
pub(crate) fn unmapped_hole<S: RvaBytes + ?Sized>(source: &S, at: u64, n: u64) -> Hole {
    Hole {
        kind: HoleKind::Unmapped,
        reason: format!(
            "{} maps nothing at RVA {at:#x}..{:#x}: no section's page-rounded size and no header page claims it, and the host leaves such space reserved and unreadable",
            source.who(),
            at + n
        ),
    }
}

/// The first byte of the `len` bytes at `rva` that [`read_rva`] would stop
/// at, found without copying a byte: a walk of the source's chunks. For a
/// reader that has already decided its answer from earlier bytes and must
/// still refuse a range it could not see.
pub(crate) fn first_absent<S: RvaBytes + ?Sized>(source: &S, rva: u32, len: u64) -> Option<u64> {
    let mut at = u64::from(rva);
    for chunk in Chunks::new(source, at, len) {
        match chunk {
            Chunk::Held(_) | Chunk::Zero(_) | Chunk::Truncated(_) => {}
            _ => return Some(at),
        }
        at += chunk.len();
    }
    None
}

// ---------------------------------------------------------------------------
// The file: a loaded image
// ---------------------------------------------------------------------------

impl RvaBytes for PeImage {
    fn base(&self) -> u64 {
        PeImage::base(self)
    }

    fn who(&self) -> Cow<'_, str> {
        Cow::Borrowed("this image")
    }

    fn hole_reason(&self, _rva: u32, _len: usize, absent: u64) -> String {
        let end = match self.chunk_at(absent, u64::MAX) {
            Chunk::Absent(n) => absent + n,
            _ => absent + 1,
        };
        format!("the memory this image was read back from did not hold RVA {absent:#x}..{end:#x}")
    }

    fn address_of(&self, _rva: u32) -> Option<u64> {
        None
    }
}

impl ModuleSource for PeImage {
    fn size_of_image(&self) -> u32 {
        u32::try_from(PeImage::size_of_image(self)).unwrap_or(u32::MAX)
    }

    /// The loader refuses an image whose `Machine` and optional-header width
    /// disagree (`check_machine`), so the width is the machine's.
    fn is_pe32_plus(&self) -> bool {
        self.is_64_bit()
    }

    fn machine(&self) -> Result<u16> {
        Ok(PeImage::machine(self))
    }

    fn directory(&self, index: usize) -> Result<Option<(u32, u32)>> {
        if index >= DIRECTORY_SLOTS {
            return Ok(None);
        }
        Ok(self.data_directory(index))
    }

    fn directory_rva(&self, index: usize) -> Result<Option<u32>> {
        if index >= DIRECTORY_SLOTS {
            return Ok(None);
        }
        Ok(self.data_directory_rva(index))
    }

    fn sections(&self) -> Result<Cow<'_, [ModuleSection]>> {
        Ok(Cow::Owned(
            PeImage::sections(self)
                .iter()
                .map(|section| ModuleSection {
                    name: section.name.clone(),
                    rva: section.rva,
                    virtual_size: section.virtual_size,
                    raw_size: section.raw_size,
                    mapped_size: section.mapped_size,
                    characteristics: section.characteristics,
                })
                .collect(),
        ))
    }

    fn entry_rva(&self) -> u32 {
        self.entry_point_rva().unwrap_or(0)
    }
}

/// A source as a read-only [`MemoryTrait`] at its base (task ARCH-AUDIT-3d):
/// a held chunk the source lends is a region, zero fill a region of zeros,
/// and a byte the source does not hold — `Absent`, or a chunk it can only
/// copy — no region, so a read of it fails as unmapped rather than reading
/// zeros (what `PeImage::as_memory` answers for a page an image was read
/// back without).
pub(crate) struct ChunkMemory<'s, S: RvaBytes + ?Sized> {
    source: &'s S,
}

/// The zero fill a [`ChunkMemory`] lends, a page at a time.
static ZERO_PAGE: [u8; 0x1000] = [0; 0x1000];

impl<S: RvaBytes + ?Sized> MemoryTrait for ChunkMemory<'_, S> {
    fn find_region(&self, addr: u64) -> Option<remu64::memory::MemoryRegionRef<'_>> {
        let at = addr.checked_sub(self.source.base())?;
        if at >= self.source.byte_len() {
            return None;
        }
        let room = usize::try_from(u64::MAX - addr).unwrap_or(usize::MAX);
        if room == 0 {
            return None;
        }
        let data: &[u8] = match self.source.chunk_at(at, u64::MAX) {
            Chunk::Held(Cow::Borrowed(bytes)) => bytes,
            Chunk::Zero(n) | Chunk::Truncated(n) => {
                &ZERO_PAGE[..usize::try_from(n)
                    .unwrap_or(usize::MAX)
                    .min(ZERO_PAGE.len())]
            }
            _ => return None,
        };
        Some(remu64::memory::MemoryRegionRef {
            address: addr,
            data: &data[..data.len().min(room)],
            permissions: Permission::READ,
        })
    }

    fn find_region_mut(&mut self, _addr: u64) -> Option<remu64::memory::MemoryRegionMut<'_>> {
        None
    }

    fn permissions(&self, addr: u64) -> remu64::Result<Permission> {
        match self.find_region(addr) {
            Some(_) => Ok(Permission::READ),
            None => Err(remu64::EmulatorError::UnmappedMemory {
                address: addr,
                size: 1,
                kind: remu64::AccessKind::Read,
            }),
        }
    }

    fn map(&mut self, _addr: u64, _size: usize, _perms: Permission) -> remu64::Result<()> {
        Err(remu64::EmulatorError::InvalidArgument(
            "ChunkMemory is a read-only view of a module source; nothing can be mapped into it"
                .into(),
        ))
    }

    fn unmap(&mut self, _addr: u64, _size: usize) -> remu64::Result<()> {
        Err(remu64::EmulatorError::InvalidArgument(
            "ChunkMemory is a read-only view of a module source; nothing can be unmapped from it"
                .into(),
        ))
    }

    fn protect(&mut self, _addr: u64, _size: usize, _perms: Permission) -> remu64::Result<()> {
        Err(remu64::EmulatorError::InvalidArgument(
            "ChunkMemory is a read-only view of a module source; its pages cannot be re-protected"
                .into(),
        ))
    }
}

// ---------------------------------------------------------------------------
// The memory: a module mapped at a base
// ---------------------------------------------------------------------------

/// The bytes of the module mapped at a base in a memory, read through
/// [`ModuleBytes`], with one rule added: a page the memory maps **without
/// read access** is `Absent` — `MemoryTrait::read` refuses it, which is what
/// the memory bodies answered and what
/// [`PeImage::from_mapped_memory`] records for it, while `ModuleBytes` lends
/// a region whatever its rights.
pub(crate) struct MemoryBytes<'m> {
    bytes: ModuleBytes<'m>,
    memory: &'m dyn MemoryTrait,
}

impl<'m> MemoryBytes<'m> {
    /// The first `len` bytes of the module at `base` in `memory`.
    pub(crate) fn new(memory: &'m dyn MemoryTrait, base: u64, len: u64) -> Self {
        MemoryBytes {
            bytes: ModuleBytes::new(memory, base, len),
            memory,
        }
    }
}

impl ByteSource for MemoryBytes<'_> {
    fn byte_len(&self) -> u64 {
        self.bytes.byte_len()
    }

    /// The region the memory lends at `at`, asked first: one call answers
    /// the common case — held, lent, and its rights with it (a region has
    /// one permission) — where `ModuleBytes` asks `stretch_at` and then
    /// `find_region`. Where no region is lent, `ModuleBytes` answers: its
    /// stretch, or a piece copied through `read`, which checks the rights.
    fn chunk_at(&self, at: u64, max: u64) -> Chunk<'_> {
        let max = max.min(self.byte_len().saturating_sub(at)).max(1);
        let address = self.bytes.base().saturating_add(at);
        if let Some(region) = self.memory.find_region(address)
            && region.contains(address)
        {
            let lent = &region.data[region.offset(address)..];
            let n = (lent.len() as u64).min(max).max(1);
            if !region.permissions.contains(Permission::READ) {
                return Chunk::Absent(n);
            }
            return Chunk::Held(Cow::Borrowed(&lent[..n as usize]));
        }
        self.bytes.chunk_at(at, max)
    }

    fn slice(&self, at: u64, len: u64) -> std::result::Result<&[u8], SliceGap> {
        crate::byte_source::slice_by_chunks(self, at, len)
    }
}

impl RvaBytes for MemoryBytes<'_> {
    fn base(&self) -> u64 {
        self.bytes.base()
    }

    fn who(&self) -> Cow<'_, str> {
        Cow::Owned(format!("the module mapped at {:#x}", self.bytes.base()))
    }

    /// The memory's own sentence: its `read` error over the range the reader
    /// asked for — read again, on this failure path only.
    fn hole_reason(&self, rva: u32, len: usize, absent: u64) -> String {
        let address = self.bytes.base().saturating_add(u64::from(rva));
        let mut buffer = vec![0u8; len];
        match self.memory.read(address, &mut buffer) {
            Err(error) => error.to_string(),
            Ok(()) => format!(
                "the memory reads the range but does not hold RVA {absent:#x} as the module's (no region, or no read access)"
            ),
        }
    }

    fn address_of(&self, rva: u32) -> Option<u64> {
        self.bytes.base().checked_add(u64::from(rva))
    }

    /// The memory's own [`MemoryTrait::stretch_at`]: a region it lends
    /// over zero fill is still zero fill.
    fn zero_fill_end(&self, at: u64) -> Option<u64> {
        let base = self.bytes.base();
        match self.memory.stretch_at(base.checked_add(at)?) {
            remu64::memory::Stretch::Zero { end } => {
                Some(end.saturating_sub(base).min(self.byte_len())).filter(|&end| end > at)
            }
            _ => None,
        }
    }
}

/// The module mapped at a base in a memory, as a [`ModuleSource`]: its
/// headers, walked once by [`mapped_headers`], and its bytes, read when
/// asked.
pub(crate) struct MappedModule<'m> {
    bytes: MemoryBytes<'m>,
    headers: MappedHeaders,
}

impl<'m> MappedModule<'m> {
    /// The module whose headers are at `base` in `memory`; `mapped_headers`'s
    /// refusal when they are not a PE's or the memory does not hold them.
    pub(crate) fn new(memory: &'m dyn MemoryTrait, base: u64) -> Result<Self> {
        let headers = mapped_headers(memory, base)?;
        Ok(MappedModule {
            bytes: MemoryBytes::new(memory, base, u64::from(headers.size_of_image)),
            headers,
        })
    }

    /// `base + rva`, refused by name when it overflows.
    fn address(&self, rva: u32, what: &str) -> Result<u64> {
        let base = self.bytes.base();
        base.checked_add(u64::from(rva)).ok_or_else(|| {
            anyhow!(
                "the module mapped at {base:#x} is too close to the end of the address space to hold its {what} at RVA {rva:#x}"
            )
        })
    }

    /// The `IMAGE_FILE_HEADER`'s RVA: the optional header follows its 20
    /// bytes.
    fn file_header_rva(&self) -> u32 {
        self.headers.optional_header_rva.saturating_sub(20)
    }
}

impl ByteSource for MappedModule<'_> {
    fn byte_len(&self) -> u64 {
        self.bytes.byte_len()
    }

    fn chunk_at(&self, at: u64, max: u64) -> Chunk<'_> {
        self.bytes.chunk_at(at, max)
    }

    fn slice(&self, at: u64, len: u64) -> std::result::Result<&[u8], SliceGap> {
        self.bytes.slice(at, len)
    }
}

impl RvaBytes for MappedModule<'_> {
    fn base(&self) -> u64 {
        self.bytes.base()
    }

    fn who(&self) -> Cow<'_, str> {
        self.bytes.who()
    }

    fn hole_reason(&self, rva: u32, len: usize, absent: u64) -> String {
        self.bytes.hole_reason(rva, len, absent)
    }

    fn address_of(&self, rva: u32) -> Option<u64> {
        self.bytes.address_of(rva)
    }

    fn zero_fill_end(&self, at: u64) -> Option<u64> {
        self.bytes.zero_fill_end(at)
    }
}

impl ModuleSource for MappedModule<'_> {
    fn size_of_image(&self) -> u32 {
        self.headers.size_of_image
    }

    fn is_pe32_plus(&self) -> bool {
        self.headers.is_64_bit
    }

    fn machine(&self) -> Result<u16> {
        let base = self.bytes.base();
        self.bytes
            .memory
            .read_u16(self.address(self.file_header_rva(), "file header")?)
            .with_context(|| format!("reading the Machine field of the module mapped at {base:#x}"))
    }

    fn directory(&self, index: usize) -> Result<Option<(u32, u32)>> {
        Ok(
            directory_slot(self.bytes.memory, self.bytes.base(), &self.headers, index)?
                .filter(|&(rva, size)| rva != 0 && size != 0),
        )
    }

    fn directory_rva(&self, index: usize) -> Result<Option<u32>> {
        Ok(
            directory_slot(self.bytes.memory, self.bytes.base(), &self.headers, index)?
                .map(|(rva, _)| rva)
                .filter(|&rva| rva != 0),
        )
    }

    fn sections(&self) -> Result<Cow<'_, [ModuleSection]>> {
        let base = self.bytes.base();
        let memory = self.bytes.memory;
        let file_header = self.file_header_rva();
        let section_alignment = memory
            .read_u32(self.address(
                self.headers.optional_header_rva.saturating_add(32),
                "SectionAlignment",
            )?)
            .with_context(|| {
                format!("reading SectionAlignment of the module mapped at {base:#x}")
            })?;
        let optional_size = memory
            .read_u16(self.address(file_header + 16, "SizeOfOptionalHeader")?)
            .with_context(|| {
                format!("reading SizeOfOptionalHeader of the module mapped at {base:#x}")
            })?;
        let table = self.headers.optional_header_rva + u32::from(optional_size);
        let mut sections = Vec::new();
        for index in 0..u32::from(self.headers.section_count) {
            let mut header = [0u8; 40];
            let rva = table + index * 40;
            memory
                .read(self.address(rva, "section table")?, &mut header)
                .with_context(|| {
                    format!(
                        "reading section header {index} of the module mapped at {base:#x} at RVA {rva:#x}"
                    )
                })?;
            let word = |at: usize| {
                u32::from_le_bytes([header[at], header[at + 1], header[at + 2], header[at + 3]])
            };
            let name = &header[..8];
            let name = &name[..name.iter().position(|&b| b == 0).unwrap_or(8)];
            let (rva, virtual_size, raw_size) = (word(12), word(8), word(16));
            sections.push(ModuleSection {
                name: String::from_utf8_lossy(name).into_owned(),
                rva,
                virtual_size,
                raw_size,
                mapped_size: loader_extent(
                    rva,
                    virtual_size,
                    raw_size,
                    section_alignment,
                    self.headers.size_of_image,
                ),
                characteristics: word(36),
            });
        }
        Ok(Cow::Owned(sections))
    }

    fn entry_rva(&self) -> u32 {
        self.headers.entry_rva
    }

    fn with_memory<R>(&self, f: impl FnOnce(&dyn MemoryTrait) -> R) -> R {
        f(self.bytes.memory)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use remu64::memory::OwnedMemory;

    const BASE: u64 = 0x10_0000;

    /// An x64 image of `.text` and `.rdata` with `SizeOfImage` past them, so
    /// its tail is `Unmapped`.
    fn fixture() -> Vec<u8> {
        use crate::parsed_image::pe_fixture::*;
        Fixture::x64()
            .section(Section::text(vec![0xC3; 0x100]))
            .section(Section::rdata(vec![0x5A; 0x100]))
            .build()
    }

    /// Three pages: held, not mapped, held without read access.
    fn three_pages() -> OwnedMemory {
        let mut memory = OwnedMemory::new();
        memory.map(BASE, 0x1000, Permission::READ).unwrap();
        memory.write_code(BASE, &[0x11; 0x1000]).unwrap();
        memory.map(BASE + 0x2000, 0x1000, Permission::NONE).unwrap();
        memory.write_code(BASE + 0x2000, &[0x33; 0x1000]).unwrap();
        memory
    }

    #[test]
    fn held_bytes_read_and_an_absent_page_is_a_hole_with_the_memorys_sentence() {
        let memory = three_pages();
        let bytes = MemoryBytes::new(&memory, BASE, 0x3000);
        let mut buffer = [0u8; 0x10];
        assert_eq!(read_rva(&bytes, 0xFF0, &mut buffer), Ok(Read::default()));
        assert_eq!(buffer, [0x11; 0x10]);
        let mut buffer = [0u8; 0x20];
        let hole = read_rva(&bytes, 0xFF0, &mut buffer).unwrap_err();
        assert_eq!(hole.kind, HoleKind::Absent);
        let mut expected = [0u8; 0x20];
        let sentence = memory.read(BASE + 0xFF0, &mut expected).unwrap_err();
        assert_eq!(hole.reason, sentence.to_string());
        assert_eq!(first_absent(&bytes, 0, 0x3000), Some(0x1000));
    }

    /// A page mapped without read access is a hole, as `read` refuses it,
    /// though `ModuleBytes` lends it.
    #[test]
    fn a_page_without_read_access_is_a_hole() {
        let memory = three_pages();
        let bytes = MemoryBytes::new(&memory, BASE, 0x3000);
        assert!(matches!(
            ModuleBytes::new(&memory, BASE, 0x3000).chunk_at(0x2000, 0x10),
            Chunk::Held(_)
        ));
        let mut buffer = [0u8; 4];
        let hole = read_rva(&bytes, 0x2000, &mut buffer).unwrap_err();
        assert_eq!(hole.kind, HoleKind::Absent);
        assert!(
            hole.reason.to_lowercase().contains("permission"),
            "{}",
            hole.reason
        );
        assert_eq!(first_absent(&bytes, 0x2000, 0x1000), Some(0x2000));
    }

    #[test]
    fn a_range_past_the_source_or_above_the_address_space_is_a_hole_of_its_own_kind() {
        let memory = three_pages();
        let bytes = MemoryBytes::new(&memory, BASE, 0x1000);
        let mut buffer = [0u8; 8];
        assert_eq!(
            read_rva(&bytes, 0xFFC, &mut buffer).unwrap_err().kind,
            HoleKind::End
        );
        let top = MemoryBytes::new(&memory, u64::MAX - 0x10, 0x10);
        assert_eq!(
            read_rva(&top, 0x20, &mut buffer).unwrap_err().kind,
            HoleKind::AboveBase
        );
    }

    /// The image's side of the rule: `Unmapped` is an `Unmapped` hole (task
    /// ARCH-AUDIT-2a0 fix round 1; zeros and tainted before), and an image
    /// read back out of a memory that did not hold a page holds an `Absent`
    /// hole there, never zeros.
    #[test]
    fn an_image_read_back_without_a_page_has_a_hole_and_unmapped_space_is_a_hole_too() {
        let file = fixture();
        let image = PeImage::load(&file).unwrap();
        let mut memory = OwnedMemory::new();
        image.map_into(&mut memory).unwrap();
        let base = image.base();
        let last = PeImage::size_of_image(&image);
        // Space past the last section is `Unmapped`: a hole of its kind.
        if let Some(rva) = (0..last)
            .step_by(0x1000)
            .find(|&rva| matches!(image.chunk_at(rva, 1), Chunk::Unmapped(_)))
        {
            let mut buffer = [0xAAu8; 4];
            let hole = read_rva(&image, rva as u32, &mut buffer).unwrap_err();
            assert_eq!(hole.kind, HoleKind::Unmapped, "{}", hole.reason);
        }
        memory.unmap(base + 0x1000, 0x1000).unwrap();
        let read_back = PeImage::from_mapped_memory(&memory, base).unwrap();
        let mut buffer = [0u8; 4];
        let hole = read_rva(&read_back, 0x1000, &mut buffer).unwrap_err();
        assert_eq!(hole.kind, HoleKind::Absent);
        assert!(hole.reason.contains("0x1000..0x2000"), "{}", hole.reason);
    }

    /// O3 (task ARCH-AUDIT-2a1): `ImageMemory` over an image read back out of
    /// a memory that did not hold a page refuses that page, naming it — it
    /// lent zeros before — and says `Absent` there without reading; the
    /// bytes around it still read.
    #[test]
    fn image_memory_over_a_read_back_image_refuses_an_absent_page() {
        let file = fixture();
        let image = PeImage::load(&file).unwrap();
        let mut memory = OwnedMemory::new();
        image.map_into(&mut memory).unwrap();
        let base = image.base();
        memory.unmap(base + 0x1000, 0x1000).unwrap();
        let read_back = PeImage::from_mapped_memory(&memory, base).unwrap();
        let view = read_back.as_memory();
        let mut buffer = [0xAAu8; 4];
        let error = view
            .read(base + 0x1000, &mut buffer)
            .expect_err("an absent page is refused, not read as zeros");
        assert!(
            error.to_string().contains(&format!("{:#x}", base + 0x1000)),
            "the refusal names the page: {error}"
        );
        assert!(
            view.read(base + 0xffe, &mut buffer).is_err(),
            "a read into the hole fails"
        );
        assert_eq!(
            view.stretch_at(base + 0x1000),
            remu64::memory::Stretch::Absent { end: base + 0x2000 }
        );
        assert!(
            view.read(base, &mut buffer).is_ok(),
            "the header page still reads"
        );
        assert!(
            view.read(base + 0x2000, &mut buffer).is_ok(),
            "the page after still reads"
        );
    }

    /// A file whose `SectionAlignment` is 64 KiB, as `SysWOW64\kernel32.dll`'s
    /// is: two sections of 0x100 bytes at 0x10000 and 0x20000, and
    /// `SizeOfImage` two alignments past the second.
    fn sixty_four_k_fixture() -> Vec<u8> {
        use crate::parsed_image::pe_fixture::*;
        let mut file = Fixture::x64()
            .size_of_image(0x40000)
            .section(Section::new(
                ".text",
                0x10000,
                0x6000_0020,
                vec![0xC3; 0x100],
            ))
            .section(Section::new(
                ".rdata",
                0x20000,
                0x4000_0040,
                vec![0x5A; 0x100],
            ))
            .build();
        let e_lfanew = u32::from_le_bytes(file[0x3c..0x40].try_into().unwrap()) as usize;
        let section_alignment = e_lfanew + 24 + 32;
        file[section_alignment..section_alignment + 4].copy_from_slice(&0x10000u32.to_le_bytes());
        file
    }

    /// What the host maps in a loaded file's address space that no
    /// section's page-rounded size covers — past the last section, and in a
    /// section's or the headers' extent past its page under an alignment
    /// above a page — is nothing: reserved, unreadable
    /// (`tests/loaded_image_host_oracle.rs`, `TAIL_ANSWER`, task
    /// ARCH-AUDIT-2a0 fix round 1). The read rule refuses it as an
    /// [`HoleKind::Unmapped`] hole, never zeros.
    #[test]
    fn a_loaded_files_tail_and_slack_are_unmapped_holes_never_zeros() {
        let file = sixty_four_k_fixture();
        let image = PeImage::load(&file).unwrap();
        let mut buffer = [0xAAu8; 4];
        // Inside the first page of `.text`: its bytes, then its zero fill.
        assert_eq!(read_rva(&image, 0x10000, &mut buffer), Ok(Read::default()));
        assert_eq!(buffer, [0xC3; 4]);
        assert_eq!(read_rva(&image, 0x10FFC, &mut buffer), Ok(Read::default()));
        assert_eq!(buffer, [0; 4]);
        for (rva, what) in [
            (0x1000, "the headers past their page"),
            (0x11000, ".text past its page"),
            (0x1FFFC, ".text's last slack bytes"),
            (0x21000, ".rdata past its page"),
            (0x30000, "the tail past the last section"),
        ] {
            let hole = read_rva(&image, rva, &mut buffer)
                .map(|read| (read, buffer))
                .expect_err(what);
            assert_eq!(hole.kind, HoleKind::Unmapped, "{what}: {}", hole.reason);
        }
        assert_eq!(first_absent(&image, 0x10000, 0x2000), Some(0x11000));
        assert_eq!(image.zero_fill_end(0x11000), None);
    }
    /// Both sources answer the same header facts for the same module.
    #[test]
    fn both_sources_state_the_same_header_facts() {
        let file = fixture();
        let image = PeImage::load(&file).unwrap();
        let mut memory = OwnedMemory::new();
        image.map_into(&mut memory).unwrap();
        let module = MappedModule::new(&memory, image.base()).unwrap();
        assert_eq!(
            ModuleSource::size_of_image(&module),
            ModuleSource::size_of_image(&image)
        );
        assert_eq!(module.is_pe32_plus(), image.is_pe32_plus());
        assert_eq!(
            module.machine().unwrap(),
            ModuleSource::machine(&image).unwrap()
        );
        for index in 0..20 {
            assert_eq!(
                module.directory(index).unwrap(),
                image.directory(index).unwrap(),
                "slot {index}"
            );
            assert_eq!(
                module.directory_rva(index).unwrap(),
                image.directory_rva(index).unwrap(),
                "slot {index}'s RVA"
            );
        }
        assert_eq!(
            module.sections().unwrap(),
            ModuleSource::sections(&image).unwrap()
        );
        assert_eq!(module.who(), "the module mapped at 0x140000000");
        assert_eq!(image.who(), "this image");
    }
}
