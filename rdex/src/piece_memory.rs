//! Captured memory as pieces of files, mapped (task ARCH-AUDIT-2a1, VectRE
//! request R37.1): a producer that keeps a process's memory in files — a
//! dumper's folder of regions, the live reads of the cross-capture oracle —
//! hands [`PieceMemory::map`] a list of [`Piece`]s, and gets one read-only
//! [`MemoryTrait`] that is `Send + Sync` and whose bytes live in the OS page
//! cache, not in this process's private memory, wherever mapping them is
//! sound.
//!
//! # Why mapped
//!
//! VectRE measured reading every piece into private memory at +1172 MiB on
//! a full scan of a 1.2 GB dumper folder (AdenLand, 3,930 regions). A safe
//! *windowed* backing (a bounded cache of copies, `window`) keeps private
//! memory down too, and it is a `MemoryTrait` (it is this type's own
//! fallback below). What it loses is zero-copy lending: `find_region` lends
//! bytes tied to `&self`, which a window that may be evicted cannot keep
//! alive, so it answers `None` and every read is a copy, and a read that
//! misses costs a positioned read of the file. Measured on AdenLand (fix
//! round 2, `tests/piece_memory_adenland.rs`, off-line, one release build,
//! three interleaved rounds; dated in the task's report): with its best
//! shape inside R37's bound (4 KiB windows, 8,192 of them, 32 MiB), the
//! windows cost at most 48 MiB more private memory than the mapping on
//! every workload, within R37's 64 MiB, and are 2.13 to 2.30 times slower on the
//! scattered pointer chase over `Engine.dll`, `Core.dll` and their
//! neighbours (VectRE's worst workload; the bar was 2 times): the misses are
//! positioned reads where the mapping is the page cache. So the mapping
//! stays where it is sound.
//!
//! # The `unsafe`
//!
//! `memmap2::Mmap::map` is an argued `#[expect(unsafe_code)]` of `rdex`;
//! its argument is beside it (`Mapping::open`) and rests on three facts
//! of the host, each measured by a test against the OS
//! (`tests/piece_memory_share_mode.rs`): a deny-write open is refused while
//! any handle holds write access; a write open is refused while ours lives;
//! and a writable section object or view whose handles are closed still
//! blocks the deny-write open. Those are facts of a local file system, so a
//! file is mapped only on a volume of a local fixed disk, which one more
//! argued `unsafe` asks the OS (`NtQueryVolumeInformationFile`, its
//! declaration and its one call, in `volume`).
//!
//! # Where a file is not mapped
//!
//! A file on a share, on removable media, on a volume the query cannot
//! place, and every file on a host that is not Windows (the owner's ruling
//! Q7, 2026-10-16: share modes are a Windows facility) is read safely,
//! through a bounded cache of windows of the file (`window`, fix round 2):
//! every read is a copy out of a window read by a positioned read, at most
//! `WINDOW_COUNT` windows of `WINDOW_PAGE` bytes are held at once, so
//! the private memory it costs is bounded whatever the size of the files.
//! Such a piece lends no region (`find_region` is `None` over it, which
//! `MemoryTrait` allows; callers read). A piece a read of which failed is
//! unreadable from then on, by `read`, `stretch_at` and `permissions` alike,
//! with the reason kept.

mod window;

use std::collections::HashMap;
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

/// The bytes of one window of the safe backing (fix round 2): the fastest
/// shape measured on AdenLand's scattered reads (4 KiB: 2.13 to 2.30 times
/// the mapping's time on the pointer chase over three rounds, 2.04 and 2.22
/// in single rounds; 8 KiB 2.57, 16 KiB 3.2, 64 KiB 5.5 to 7.6, 256 KiB
/// 19.5), see the task report's Part 1 table.
const WINDOW_PAGE: u64 = 4 << 10;
/// The most windows the safe backing holds at once: with [`WINDOW_PAGE`],
/// 32 MiB, half of R37's 64 MiB growth threshold. Measured, the windowed
/// backing grew at most 48 MiB more than the mapping, of which the windows
/// are at most 32 MiB; the rest was not attributed (the allocator's
/// retention of the per-miss buffers is the likely share, not measured).
const WINDOW_COUNT: usize = 8192;

use remu64::memory::{
    MaterializedRun, MemoryRegionMut, MemoryRegionRef, MemoryTrait, PermissionSpan, Stretch,
};
use remu64::{AccessKind, EmulatorError, Permission};

use crate::limits::MAX_SNAPSHOT_PIECES;

/// The address width a snapshot's addresses, and its pieces, are held to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub enum AddressWidth {
    /// A 32-bit process, or the 32-bit (guest-only) view of a WoW64 one:
    /// every address below 2^32.
    Bits32,
    /// A 64-bit process, or a WoW64 process with both of its worlds in one
    /// snapshot (`ProcessWorlds::Wow64Both`, task ARCH-AUDIT-2a2): every
    /// address below 2^57, the user half of an address space with
    /// five-level paging (the owner's ruling Q6, 2026-10-16), which holds
    /// every real capture.
    Bits64,
}

impl AddressWidth {
    /// One past the highest address a byte of this width may have.
    pub fn limit(self) -> u128 {
        match self {
            AddressWidth::Bits32 => 1 << 32,
            AddressWidth::Bits64 => 1 << 57,
        }
    }
}

/// One piece of captured memory: `len` bytes at `base`, read from `file` at
/// `offset`. Equal when every field is, `permissions` by its bits.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct Piece {
    /// The address of its first byte in the process.
    pub base: u64,
    /// How many bytes.
    pub len: u64,
    /// The file that holds them.
    pub file: PathBuf,
    /// Where in the file the first byte is.
    pub offset: u64,
    /// What the process could do with them.
    pub permissions: Permission,
}

impl PartialEq for Piece {
    fn eq(&self, other: &Piece) -> bool {
        self.base == other.base
            && self.len == other.len
            && self.file == other.file
            && self.offset == other.offset
            && self.permissions.bits() == other.permissions.bits()
    }
}

impl Eq for Piece {}

impl Piece {
    /// `len` bytes at `base`, from `file` at `offset`.
    pub fn new(
        base: u64,
        len: u64,
        file: impl Into<PathBuf>,
        offset: u64,
        permissions: Permission,
    ) -> Self {
        Piece {
            base,
            len,
            file: file.into(),
            offset,
            permissions,
        }
    }

    fn end(&self) -> u64 {
        self.base + self.len
    }
}

/// Why [`PieceMemory::map`] refused a list of pieces. Each names the first
/// piece that decided it, by its index in the list as handed in.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub enum PieceRefusal {
    /// Two pieces share an address (`PE0270`).
    #[non_exhaustive]
    Overlap {
        /// The piece that starts lower (index as handed in).
        first: usize,
        /// The piece that starts inside it.
        second: usize,
        /// The first shared address.
        at: u64,
    },
    /// `base + len` passes the address width, or overflows (`PE0271`).
    #[non_exhaustive]
    BeyondAddressWidth {
        /// The piece.
        piece: usize,
        /// One past its last byte, computed without overflow.
        end: u128,
        /// The width it was held to.
        width: AddressWidth,
    },
    /// A piece of no bytes (`PE0272`).
    #[non_exhaustive]
    Empty {
        /// The piece.
        piece: usize,
    },
    /// The file is not there or cannot be opened (`PE0273`).
    #[non_exhaustive]
    FileMissing {
        /// The first piece naming the file.
        piece: usize,
        /// The file.
        path: PathBuf,
        /// The OS error.
        error: String,
    },
    /// `offset + len` passes the file's length (`PE0274`).
    #[non_exhaustive]
    FileShort {
        /// The piece.
        piece: usize,
        /// The file.
        path: PathBuf,
        /// The file's length.
        file_len: u64,
        /// The length the piece needs, `offset + len`.
        needed: u128,
    },
    /// Another handle holds the file open for writing (or for deletion), so
    /// it cannot be mapped soundly (`PE0275`).
    #[non_exhaustive]
    FileHeldForWriting {
        /// The first piece naming the file.
        piece: usize,
        /// The file.
        path: PathBuf,
    },
    /// More pieces than [`MAX_SNAPSHOT_PIECES`], refused before any is
    /// opened (`PE0276`).
    #[non_exhaustive]
    TooMany {
        /// How many were handed in.
        count: usize,
        /// The ceiling.
        limit: usize,
    },
}

impl PieceRefusal {
    /// The diagnostics registry's code for this refusal.
    pub fn code(&self) -> &'static str {
        use crate::diagnostics as d;
        match self {
            PieceRefusal::Overlap { .. } => d::PIECES_OVERLAP,
            PieceRefusal::BeyondAddressWidth { .. } => d::PIECE_BEYOND_ADDRESS_WIDTH,
            PieceRefusal::Empty { .. } => d::PIECE_EMPTY,
            PieceRefusal::FileMissing { .. } => d::PIECE_FILE_MISSING,
            PieceRefusal::FileShort { .. } => d::PIECE_FILE_SHORT,
            PieceRefusal::FileHeldForWriting { .. } => d::PIECE_FILE_HELD_FOR_WRITING,
            PieceRefusal::TooMany { .. } => d::TOO_MANY_PIECES,
        }
    }
}

impl std::fmt::Display for PieceRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let code = self.code();
        match self {
            PieceRefusal::Overlap { first, second, at } => write!(
                f,
                "{code}: pieces {first} and {second} both hold the address {at:#x}"
            ),
            PieceRefusal::BeyondAddressWidth { piece, end, width } => write!(
                f,
                "{code}: piece {piece} ends at {end:#x}, past the {width:?} address width's {:#x}",
                width.limit()
            ),
            PieceRefusal::Empty { piece } => write!(f, "{code}: piece {piece} holds no bytes"),
            PieceRefusal::FileMissing { piece, path, error } => write!(
                f,
                "{code}: piece {piece}'s file {} cannot be opened: {error}",
                path.display()
            ),
            PieceRefusal::FileShort {
                piece,
                path,
                file_len,
                needed,
            } => write!(
                f,
                "{code}: piece {piece} needs {needed:#x} bytes of {}, which holds {file_len:#x}",
                path.display()
            ),
            PieceRefusal::FileHeldForWriting { piece, path } => write!(
                f,
                "{code}: piece {piece}'s file {} is open for writing elsewhere, so it is not mapped (a mapped file that changes is undefined behaviour)",
                path.display()
            ),
            PieceRefusal::TooMany { count, limit } => write!(
                f,
                "{code}: {count} pieces, above MAX_SNAPSHOT_PIECES ({limit}); none was opened"
            ),
        }
    }
}

impl std::error::Error for PieceRefusal {}

/// Pieces of files as one read-only `MemoryTrait + Send + Sync`. Between
/// pieces, `Stretch::Absent`. A piece of a file on a local fixed disk is
/// mapped, and its bytes live in the OS page cache, not in this process's
/// private memory; any other piece is read through a bounded cache of
/// windows of its file (see the module documentation).
pub struct PieceMemory {
    /// Sorted by base, not overlapping.
    pieces: Vec<Piece>,
    /// Per piece (same order), the mapping that holds it.
    mapping_of: Vec<usize>,
    /// One per distinct file.
    mappings: Vec<Mapping>,
    /// The windows of every file that is read rather than mapped.
    windows: window::Windows,
    /// Per piece (same order), for a piece whose file is read rather than
    /// mapped: why a read of it failed, once one has. The failure is kept,
    /// so every later read, `stretch_at` and `permissions` answer the same.
    failed: Vec<OnceLock<String>>,
}

impl std::fmt::Debug for PieceMemory {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PieceMemory")
            .field("pieces", &self.pieces.len())
            .field("files", &self.mappings.len())
            .finish()
    }
}

impl PieceMemory {
    /// Validates all pieces, then opens every file, and maps each one on a
    /// local fixed disk. A failure refuses the whole set (no partial memory),
    /// naming the first piece by its index as handed in. The pieces need not
    /// be sorted; they are sorted here.
    ///
    /// The checks, in order: the count against [`MAX_SNAPSHOT_PIECES`]
    /// (before anything is reserved), each piece empty or past the width, two
    /// pieces overlapping, then per distinct file: opened (refused if
    /// another handle writes it), long enough for every piece it holds,
    /// mapped when its volume is a local fixed disk. A file elsewhere (a
    /// share, removable media, any volume whose share access this host does
    /// not enforce) is not mapped: its pieces are read through the windows.
    pub fn map(pieces: Vec<Piece>, width: AddressWidth) -> Result<PieceMemory, PieceRefusal> {
        if pieces.len() > MAX_SNAPSHOT_PIECES {
            return Err(PieceRefusal::TooMany {
                count: pieces.len(),
                limit: MAX_SNAPSHOT_PIECES,
            });
        }
        for (index, piece) in pieces.iter().enumerate() {
            if piece.len == 0 {
                return Err(PieceRefusal::Empty { piece: index });
            }
            let end = u128::from(piece.base) + u128::from(piece.len);
            if end > width.limit() {
                return Err(PieceRefusal::BeyondAddressWidth {
                    piece: index,
                    end,
                    width,
                });
            }
        }
        let mut order: Vec<usize> = (0..pieces.len()).collect();
        order.sort_by_key(|&index| (pieces[index].base, index));
        for pair in order.windows(2) {
            let (low, high) = (&pieces[pair[0]], &pieces[pair[1]]);
            if high.base < low.end() {
                return Err(PieceRefusal::Overlap {
                    first: pair[0],
                    second: pair[1],
                    at: high.base,
                });
            }
        }
        // One mapping per distinct file, opened in the order the pieces were
        // handed in, so a refusal names the first piece that names the file.
        // Deduplicated by hash (review 2a1 A I6): a folder of one file per
        // region is 10^5 files.
        let mut files: Vec<(&Path, usize)> = Vec::new();
        let mut file_index: HashMap<&Path, usize> = HashMap::new();
        let mut mapping_of_original = vec![0usize; pieces.len()];
        for (index, piece) in pieces.iter().enumerate() {
            let at = *file_index.entry(piece.file.as_path()).or_insert_with(|| {
                files.push((piece.file.as_path(), index));
                files.len() - 1
            });
            mapping_of_original[index] = at;
        }
        let mut mappings = Vec::new();
        for &(path, first) in &files {
            mappings.push(Mapping::open(path, first)?);
        }
        for (index, piece) in pieces.iter().enumerate() {
            let mapping = &mappings[mapping_of_original[index]];
            let needed = u128::from(piece.offset) + u128::from(piece.len);
            if needed > u128::from(mapping.len) {
                return Err(PieceRefusal::FileShort {
                    piece: index,
                    path: piece.file.clone(),
                    file_len: mapping.len,
                    needed,
                });
            }
        }
        let mapping_of = order
            .iter()
            .map(|&index| mapping_of_original[index])
            .collect();
        let mut pieces = pieces;
        let mut slots: Vec<Option<Piece>> = pieces.drain(..).map(Some).collect();
        let sorted = order
            .iter()
            .map(|&index| slots[index].take().expect("each piece is taken once"))
            .collect();
        Ok(PieceMemory {
            failed: (0..order.len()).map(|_| OnceLock::new()).collect(),
            windows: window::Windows::new(WINDOW_PAGE, WINDOW_COUNT),
            pieces: sorted,
            mapping_of,
            mappings,
        })
    }

    /// The pieces, sorted by base.
    pub fn pieces(&self) -> &[Piece] {
        &self.pieces
    }

    /// How many distinct files are mapped (the rest are read by the safe
    /// fallback): for the tests of the volume rule.
    #[cfg(all(test, windows))]
    fn mapped_files(&self) -> usize {
        self.mappings.iter().filter(|m| m.map.is_some()).count()
    }

    /// The piece holding `addr`, by index.
    fn piece_at(&self, addr: u64) -> Option<usize> {
        let index = self
            .pieces
            .partition_point(|piece| piece.base <= addr)
            .checked_sub(1)?;
        (addr < self.pieces[index].end()).then_some(index)
    }

    /// The mapped view of piece `index`; `None` for a piece the windows
    /// read.
    fn mapped(&self, index: usize) -> Option<&[u8]> {
        #[cfg(windows)]
        {
            let piece = &self.pieces[index];
            let map = self.mappings[self.mapping_of[index]].map.as_ref()?;
            let from = usize::try_from(piece.offset).ok()?;
            let to = usize::try_from(piece.offset.checked_add(piece.len)?).ok()?;
            map.get(from..to)
        }
        #[cfg(not(windows))]
        {
            let _ = index;
            None
        }
    }

    /// Whether a read of piece `index` has failed (and so it stays).
    fn has_failed(&self, index: usize) -> bool {
        self.failed[index].get().is_some()
    }

    /// Fill `out` from `offset` bytes into piece `index`, which `out` does
    /// not run past: a copy out of the map, or out of the windows. A failed
    /// window read is kept as the failure of the piece that asked for it,
    /// and of that piece only: a window may also hold a neighbouring piece's
    /// bytes (a 4 KiB window spans small pieces), so a file truncated in a
    /// neighbour's range can fail this piece although its own bytes would
    /// still read. That is conservative (an error, never wrong bytes).
    fn read_piece(&self, index: usize, offset: u64, out: &mut [u8]) -> Result<(), String> {
        if let Some(reason) = self.failed[index].get() {
            return Err(reason.clone());
        }
        if let Some(bytes) = self.mapped(index) {
            let from = usize::try_from(offset).map_err(|_| "offset past usize".to_string())?;
            out.copy_from_slice(&bytes[from..from + out.len()]);
            return Ok(());
        }
        let piece = &self.pieces[index];
        let file = self.mapping_of[index];
        let mapping = &self.mappings[file];
        let fill = |at: u64, window: &mut [u8]| mapping.read_exact_at(at, window);
        let read = self
            .windows
            .read(file, mapping.len, piece.offset + offset, out, &fill);
        if let Err(reason) = &read {
            let _ = self.failed[index].set(reason.clone());
        }
        read
    }
}

impl MemoryTrait for PieceMemory {
    /// Lends a mapped piece's bytes; `None` over a piece the windows read
    /// (a window can be evicted while a lent slice would live), which
    /// `MemoryTrait` allows: callers read.
    fn find_region(&self, addr: u64) -> Option<MemoryRegionRef<'_>> {
        let index = self.piece_at(addr)?;
        let piece = &self.pieces[index];
        let bytes = self.mapped(index)?;
        let from = usize::try_from(addr - piece.base).ok()?;
        Some(MemoryRegionRef {
            address: addr,
            data: &bytes[from..],
            permissions: piece.permissions,
        })
    }

    fn find_region_mut(&mut self, _addr: u64) -> Option<MemoryRegionMut<'_>> {
        None
    }

    /// A fetch window inside one piece that may be read and run, copied the
    /// way `read` copies it (out of the map, or out of the windows), in one
    /// search for the piece (task B1b). A window across pieces, a piece
    /// without those rights, or a piece whose read failed declines, and the
    /// engine fetches normally, with its faults and hooks.
    #[inline]
    fn try_read_execute_window(&self, addr: u64, buf: &mut [u8]) -> bool {
        let Some(index) = self.piece_at(addr) else {
            return false;
        };
        let piece = &self.pieces[index];
        let Some(end) = addr.checked_add(buf.len() as u64) else {
            return false;
        };
        if buf.is_empty()
            || end > piece.end()
            || !piece
                .permissions
                .contains(Permission::READ | Permission::EXEC)
        {
            return false;
        }
        self.read_piece(index, addr - piece.base, buf).is_ok()
    }

    /// Piece by piece: a copy out of the map, or out of the windows. Fails
    /// as unmapped at the first byte no piece holds, or whose piece's read
    /// failed, naming it; a piece without read rights fails as denied.
    fn read(&self, addr: u64, buf: &mut [u8]) -> remu64::Result<()> {
        let mut done = 0usize;
        while done < buf.len() {
            let at = addr.wrapping_add(done as u64);
            let rest = buf.len() - done;
            let unmapped = || EmulatorError::UnmappedMemory {
                address: at,
                size: rest,
                kind: AccessKind::Read,
            };
            let index = self.piece_at(at).ok_or_else(unmapped)?;
            let piece = &self.pieces[index];
            if !piece.permissions.contains(Permission::READ) {
                return Err(EmulatorError::PermissionDenied {
                    address: at,
                    size: rest,
                    kind: AccessKind::Read,
                });
            }
            let n = ((piece.end() - at) as usize).min(rest);
            self.read_piece(index, at - piece.base, &mut buf[done..done + n])
                .map_err(|_| unmapped())?;
            done += n;
        }
        Ok(())
    }

    /// `Held` to the piece's end over a piece, `Absent` to the next piece's
    /// base between pieces. Reads nothing; a piece a read of which failed is
    /// `Absent` to its end, as its reads are.
    fn stretch_at(&self, addr: u64) -> Stretch {
        let next = self.pieces.partition_point(|piece| piece.base <= addr);
        if let Some(index) = next.checked_sub(1)
            && addr < self.pieces[index].end()
        {
            let end = self.pieces[index].end();
            return if self.has_failed(index) {
                Stretch::Absent { end }
            } else {
                Stretch::Held { end }
            };
        }
        Stretch::Absent {
            end: self.pieces.get(next).map_or(u64::MAX, |piece| piece.base),
        }
    }

    /// A piece has uniform recorded rights even if its bytes cannot be lent.
    /// A failed window stays unmapped; proving this does not open or read it.
    fn permission_span(&self, addr: u64) -> PermissionSpan {
        let next = self.pieces.partition_point(|piece| piece.base <= addr);
        if let Some(index) = next.checked_sub(1)
            && addr < self.pieces[index].end()
        {
            let piece = &self.pieces[index];
            let end = piece.end();
            return if self.has_failed(index) {
                PermissionSpan::Unmapped { end }
            } else {
                PermissionSpan::Mapped {
                    end,
                    permissions: piece.permissions,
                }
            };
        }
        let end = self.pieces.get(next).map_or(u64::MAX, |piece| piece.base);
        if end > addr {
            PermissionSpan::Unmapped { end }
        } else {
            PermissionSpan::Unknown
        }
    }

    fn materialize_run(&self, addr: u64, dst: &mut [u8]) -> remu64::Result<MaterializedRun> {
        let next = self.pieces.partition_point(|piece| piece.base <= addr);
        let cap = dst.len();
        let len_to = |end: u64| {
            NonZeroUsize::new(
                cap.min(usize::try_from(end.saturating_sub(addr)).unwrap_or(usize::MAX)),
            )
        };
        if let Some(index) = next.checked_sub(1)
            && addr < self.pieces[index].end()
        {
            let piece = &self.pieces[index];
            let Some(len) = len_to(piece.end()) else {
                return Ok(MaterializedRun::Unsupported);
            };
            if self.has_failed(index) {
                return Ok(MaterializedRun::Unmapped { len });
            }
            if !piece.permissions.contains(Permission::READ) {
                return Err(EmulatorError::PermissionDenied {
                    address: addr,
                    size: dst.len(),
                    kind: AccessKind::Read,
                });
            }
            // Pin the same index for both permissions and bytes. Failure of an
            // already-selected window is a provider refusal, not a guest hole.
            self.read_piece(index, addr - piece.base, &mut dst[..len.get()])
                .map_err(|reason| {
                    EmulatorError::InternalError(format!(
                        "materializing selected snapshot piece at {addr:#x}: {reason}"
                    ))
                })?;
            return Ok(MaterializedRun::Mapped {
                len,
                permissions: piece.permissions,
            });
        }
        let end = self.pieces.get(next).map_or(u64::MAX, |piece| piece.base);
        Ok(len_to(end).map_or(MaterializedRun::Unsupported, |len| {
            MaterializedRun::Unmapped { len }
        }))
    }

    fn permissions(&self, addr: u64) -> remu64::Result<Permission> {
        match self.piece_at(addr).filter(|&index| !self.has_failed(index)) {
            Some(index) => Ok(self.pieces[index].permissions),
            None => Err(EmulatorError::UnmappedMemory {
                address: addr,
                size: 1,
                kind: AccessKind::Read,
            }),
        }
    }

    fn map(&mut self, _addr: u64, _size: usize, _perms: Permission) -> remu64::Result<()> {
        Err(EmulatorError::InvalidArgument(
            "PieceMemory is read-only captured memory; nothing can be mapped into it".into(),
        ))
    }

    fn unmap(&mut self, _addr: u64, _size: usize) -> remu64::Result<()> {
        Err(EmulatorError::InvalidArgument(
            "PieceMemory is read-only captured memory; nothing can be unmapped from it".into(),
        ))
    }

    fn protect(&mut self, addr: u64, size: usize, _perms: Permission) -> remu64::Result<()> {
        Err(EmulatorError::PermissionDenied {
            address: addr,
            size,
            kind: AccessKind::Write,
        })
    }
}

/// One file, open, and mapped when it is on a local fixed disk (Windows);
/// otherwise its pieces are read through [`PieceMemory`]'s windows. The map
/// is declared before the file, so it is
/// dropped first: the handle outlives the view (point 2 of the argument in
/// [`Mapping::open`]).
struct Mapping {
    /// `None` for a file of no bytes (which holds no piece and which the host
    /// cannot map), and for a file on a volume whose share access is not
    /// known to be enforced.
    #[cfg(windows)]
    map: Option<memmap2::Mmap>,
    /// Kept open for the mapping's life: on Windows the share mode it was
    /// opened with is what excludes every writer of a mapped file; for a
    /// file the windows read, it is what each window is read from.
    file: std::fs::File,
    len: u64,
}

impl Mapping {
    #[cfg(windows)]
    fn open(path: &Path, piece: usize) -> Result<Mapping, PieceRefusal> {
        use std::os::windows::fs::OpenOptionsExt;
        /// `FILE_SHARE_READ`: no `FILE_SHARE_WRITE`, no `FILE_SHARE_DELETE`.
        const FILE_SHARE_READ: u32 = 0x1;
        /// `ERROR_SHARING_VIOLATION`.
        const ERROR_SHARING_VIOLATION: i32 = 32;
        let file = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ)
            .open(path)
            .map_err(|error| {
                if error.raw_os_error() == Some(ERROR_SHARING_VIOLATION) {
                    PieceRefusal::FileHeldForWriting {
                        piece,
                        path: path.to_path_buf(),
                    }
                } else {
                    PieceRefusal::FileMissing {
                        piece,
                        path: path.to_path_buf(),
                        error: error.to_string(),
                    }
                }
            })?;
        let missing = |error: std::io::Error| PieceRefusal::FileMissing {
            piece,
            path: path.to_path_buf(),
            error: error.to_string(),
        };
        let len = file.metadata().map_err(missing)?.len();
        // Mapped only where the argument below holds (review 2a1 A I5): a
        // volume on a local fixed disk, whose file system enforces share
        // access. A share (SMB, `\\wsl$`), removable media, or a volume the
        // query cannot place is read by the safe fallback instead.
        if len == 0 || !volume::is_local_fixed_disk(&file) {
            return Ok(Mapping {
                map: None,
                file,
                len,
            });
        }
        // SAFETY: `Mmap::map` is unsafe because the slice it returns must not
        // change while it is borrowed: a write to, or a truncation of, the
        // file underneath is undefined behaviour in Rust. The invariants, and
        // who upholds each:
        // 1. No writer can exist while the map lives. `file` was opened above
        //    with `share_mode(FILE_SHARE_READ)`: no FILE_SHARE_WRITE, no
        //    FILE_SHARE_DELETE. Windows refused that open if any handle
        //    already had write or delete access (ERROR_SHARING_VIOLATION,
        //    refused above as `FileHeldForWriting`), and refuses every later
        //    write or delete open while `file` is open. A writable section
        //    object or view whose handles were all closed blocks the open
        //    too (the file system asks the memory manager for user-writable
        //    references). Each of these facts is measured against the host by
        //    `tests/piece_memory_share_mode.rs` (task ARCH-AUDIT-2a1 step 0:
        //    (a), (b), (c) and (c') refused with error 32, a read-only
        //    section's control opened), on a local NTFS volume. They are the
        //    file system's to uphold, so the map is made only on a volume of a
        //    local fixed disk (`volume::is_local_fixed_disk`, fix round 1): a
        //    share's server, a `\\wsl$` (9P) path or a user-mode file system
        //    reached as a network device may let a writer the share mode does
        //    not see. Residual: a user-mode file system that presents itself
        //    as a local fixed disk and does not implement share access is
        //    trusted as one.
        // 2. Our handle outlives the map: `file` is stored beside the map in
        //    this private struct, declared after it, so it is dropped after
        //    it, and no accessor hands either out. This module upholds it.
        //    `memmap2` (0.9) also duplicates the handle into the map, so share
        //    access lives as long as the view even apart from `file`.
        // 3. Truncating a mapped file fails on Windows (ERROR_USER_MAPPED_FILE);
        //    point 1 already excludes the writer that would try. The OS
        //    upholds it.
        // 4. No `&'static [u8]` escapes: the map's bytes are reached only
        //    through `mapped`, whose slice is tied to `&self`, and
        //    `MemoryTrait::find_region` returns `MemoryRegionRef<'_>`, tied to
        //    `&self` by the trait's own signature.
        // Not an invariant of soundness, stated so no one reads it as handled:
        // a read of a mapped page that the device fails to deliver raises
        // `STATUS_IN_PAGE_ERROR` and terminates the process, where a read
        // through the windows would have returned an error. A share and
        // removable media are not mapped (above), but the query also answers
        // "a local fixed disk" for a USB hard disk (which Windows treats as
        // fixed), a VHD or VHDX mounted from an SMB share, and an iSCSI LUN:
        // unplugging the first, or losing the network under the other two,
        // terminates the process the same way as a failing local disk does
        // (review 2a1 fix-1 m6).
        #[expect(
            unsafe_code,
            reason = "memmap2::Mmap::map, a measured win (task ARCH-AUDIT-2a1 fix round 2, tests/piece_memory_adenland.rs on AdenLand, 1.2 GB, three interleaved rounds): the safe windowed backing at its best shape inside R37's bound (4 KiB x 8192) is 2.13 to 2.30 times slower on VectRE's scattered pointer chase (8.7-9.4 s against 4.1 s), above their 2x bar, for at most 48 MiB less growth (the rounds ran on a loaded host, both backings interleaved under the same load: the ratio stands, the absolute times do not); the SAFETY comment above is the argument, and tests/piece_memory_share_mode.rs measures its OS facts"
        )]
        let map = unsafe { memmap2::Mmap::map(&file) }.map_err(missing)?;
        Ok(Mapping {
            map: Some(map),
            file,
            len,
        })
    }

    #[cfg(not(windows))]
    fn open(path: &Path, piece: usize) -> Result<Mapping, PieceRefusal> {
        let missing = |error: std::io::Error| PieceRefusal::FileMissing {
            piece,
            path: path.to_path_buf(),
            error: error.to_string(),
        };
        let file = std::fs::File::open(path).map_err(missing)?;
        let len = file.metadata().map_err(missing)?.len();
        Ok(Mapping { file, len })
    }

    /// Fill `out` from `offset` of the file, now, by positioned reads (no
    /// file cursor is shared between two threads, review 2a1 A I7); `Err`
    /// with the reason when a read fails or comes up short (the file changed
    /// under a volume that does not hold writers off).
    fn read_exact_at(&self, offset: u64, out: &mut [u8]) -> Result<(), String> {
        let mut filled = 0usize;
        while filled < out.len() {
            let at = offset + filled as u64;
            let n = read_at(&self.file, &mut out[filled..], at)
                .map_err(|error| format!("reading at offset {at:#x}: {error}"))?;
            if n == 0 {
                return Err(format!(
                    "{:#x} bytes at offset {offset:#x} were asked and the file ends after {filled:#x}",
                    out.len()
                ));
            }
            filled += n;
        }
        Ok(())
    }
}

/// One positioned read: `buf.len()` bytes at most at `at`, leaving no cursor
/// another read depends on.
#[cfg(windows)]
fn read_at(file: &std::fs::File, buf: &mut [u8], at: u64) -> std::io::Result<usize> {
    std::os::windows::fs::FileExt::seek_read(file, buf, at)
}

/// One positioned read: `buf.len()` bytes at most at `at`.
#[cfg(unix)]
fn read_at(file: &std::fs::File, buf: &mut [u8], at: u64) -> std::io::Result<usize> {
    std::os::unix::fs::FileExt::read_at(file, buf, at)
}

/// A host with neither: no positioned read, so no piece is read.
#[cfg(not(any(windows, unix)))]
fn read_at(_file: &std::fs::File, _buf: &mut [u8], _at: u64) -> std::io::Result<usize> {
    Err(std::io::Error::other("no positioned read on this host"))
}

/// Which volume a file is on (Windows): the one question the mapping's
/// argument needs and std does not answer.
#[cfg(windows)]
mod volume {
    use std::ffi::c_void;
    use std::os::windows::io::AsRawHandle;

    /// `IO_STATUS_BLOCK`: a union of `NTSTATUS` and a pointer, then
    /// `ULONG_PTR Information`; both pointer-sized here.
    #[repr(C)]
    struct IoStatusBlock {
        status: usize,
        information: usize,
    }

    /// `FILE_FS_DEVICE_INFORMATION`: `DEVICE_TYPE DeviceType; ULONG
    /// Characteristics`.
    #[repr(C)]
    struct FileFsDeviceInformation {
        device_type: u32,
        characteristics: u32,
    }

    /// `FS_INFORMATION_CLASS::FileFsDeviceInformation`.
    const FILE_FS_DEVICE_INFORMATION: u32 = 4;
    /// `FILE_DEVICE_DISK`: a disk's file system (a network file system is
    /// `FILE_DEVICE_NETWORK_FILE_SYSTEM`, 0x14).
    const FILE_DEVICE_DISK: u32 = 0x7;
    /// `FILE_REMOVABLE_MEDIA`.
    const FILE_REMOVABLE_MEDIA: u32 = 0x1;
    /// `FILE_REMOTE_DEVICE`.
    const FILE_REMOTE_DEVICE: u32 = 0x10;

    // The declaration is `unsafe` to write because nothing checks it against
    // the export: it is the documented signature (ntifs.h, `NTSYSCALLAPI
    // NTSTATUS NTAPI NtQueryVolumeInformationFile(HANDLE, PIO_STATUS_BLOCK,
    // PVOID, ULONG, FS_INFORMATION_CLASS)`), and the call below is its only
    // use. `raw-dylib`: no import library is needed. On x86 the import is
    // named undecorated, as ntdll exports it (review 2a1 fix-1 m5; an i686
    // program with this declaration, built with rustc 1.99, imports and
    // calls the undecorated name with the attribute and without it, so the
    // attribute pins the toolchain's default rather than changing it; rdex
    // itself does not build for i686, remu64's size asserts are 64-bit).
    #[expect(
        unsafe_code,
        reason = "required FFI: the declaration of ntdll's NtQueryVolumeInformationFile, called once below (task ARCH-AUDIT-2a1 fix round 1, review A I5)"
    )]
    #[cfg_attr(not(target_arch = "x86"), link(name = "ntdll", kind = "raw-dylib"))]
    #[cfg_attr(
        target_arch = "x86",
        link(name = "ntdll", kind = "raw-dylib", import_name_type = "undecorated")
    )]
    unsafe extern "system" {
        fn NtQueryVolumeInformationFile(
            file: *mut c_void,
            io_status: *mut IoStatusBlock,
            information: *mut c_void,
            length: u32,
            class: u32,
        ) -> i32;
    }

    /// Whether `file` is on a volume of a local fixed disk: a disk file
    /// system that is neither remote nor on removable media. `false` when
    /// the query fails: an unknown volume is not trusted with a map.
    pub(super) fn is_local_fixed_disk(file: &std::fs::File) -> bool {
        let mut io_status = IoStatusBlock {
            status: 0,
            information: 0,
        };
        let mut info = FileFsDeviceInformation {
            device_type: 0,
            characteristics: 0,
        };
        // SAFETY: `file.as_raw_handle()` is the open handle of a `File` this
        // function borrows, so it is valid for the whole call. `io_status`
        // and `info` are distinct, aligned, writable locals of the layouts
        // the function writes (`#[repr(C)]` above, `IO_STATUS_BLOCK` and
        // `FILE_FS_DEVICE_INFORMATION`), and `length` is `info`'s exact size,
        // so the function writes inside them only; it retains no pointer
        // after it returns (a synchronous query). The declaration above is the
        // documented `NTAPI`/`system` signature of ntdll's export.
        #[expect(
            unsafe_code,
            reason = "required FFI: std has no question for a file's volume device; the answer decides whether the mapping's SAFETY argument holds (task ARCH-AUDIT-2a1 fix round 1, review A I5)"
        )]
        let status = unsafe {
            NtQueryVolumeInformationFile(
                file.as_raw_handle(),
                &mut io_status,
                (&raw mut info).cast(),
                std::mem::size_of::<FileFsDeviceInformation>() as u32,
                FILE_FS_DEVICE_INFORMATION,
            )
        };
        status >= 0
            && info.device_type == FILE_DEVICE_DISK
            && info.characteristics & (FILE_REMOVABLE_MEDIA | FILE_REMOTE_DEVICE) == 0
    }
}

/// `PieceMemory` crosses threads and lives in shared state: pinned here, at
/// compile time.
const _: () = {
    const fn assert_send_sync<T: Send + Sync + 'static>() {}
    assert_send_sync::<PieceMemory>();
};

#[cfg(all(test, windows))]
impl PieceMemory {
    /// `pieces` (sorted) of the one file `path`, said to be `len` bytes
    /// long, read through `windows` and never mapped: the safe backing
    /// built directly, so that no share is needed (review 2a1 fix 1 N4);
    /// also for the snapshot's tests.
    pub(crate) fn windowed_for_tests(
        pieces: Vec<Piece>,
        path: &Path,
        len: u64,
        windows: window::Windows,
    ) -> PieceMemory {
        PieceMemory {
            mapping_of: pieces.iter().map(|_| 0).collect(),
            failed: pieces.iter().map(|_| OnceLock::new()).collect(),
            pieces,
            mappings: vec![Mapping {
                map: None,
                file: std::fs::File::open(path).unwrap(),
                len,
            }],
            windows,
        }
    }

    /// [`windowed_for_tests`](Self::windowed_for_tests) with windows of
    /// `page` bytes, `count` of them.
    pub(crate) fn windowed_shape_for_tests(
        pieces: Vec<Piece>,
        path: &Path,
        len: u64,
        page: u64,
        count: usize,
    ) -> PieceMemory {
        Self::windowed_for_tests(pieces, path, len, window::Windows::new(page, count))
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    /// A file of `len` bytes, byte `i` being `i ^ 0x5A`, in a directory of
    /// this process under the host's temp directory, and the directory.
    fn file(name: &str, len: usize) -> (PathBuf, PathBuf) {
        let dir =
            std::env::temp_dir().join(format!("rdex-piece-volume-{}-{name}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(name);
        let bytes: Vec<u8> = (0..len).map(|i| (i as u8) ^ 0x5A).collect();
        std::fs::write(&path, bytes).unwrap();
        (path, dir)
    }

    /// `pieces` (sorted) of the one file `path`, said to be `len` bytes
    /// long, read through `windows` and never mapped: the safe backing,
    /// built directly so that no share is needed (review 2a1 fix 1 N4).
    fn fallback(
        pieces: Vec<Piece>,
        path: &Path,
        len: u64,
        windows: window::Windows,
    ) -> PieceMemory {
        PieceMemory::windowed_for_tests(pieces, path, len, windows)
    }

    /// `path` (on a drive letter) through the administrative share of its
    /// drive on this host: `\\localhost\D$\...`.
    fn through_the_share(path: &Path) -> Option<PathBuf> {
        let text = path.to_str()?;
        let (drive, rest) = text.split_once(":\\")?;
        Some(PathBuf::from(format!(r"\\localhost\{drive}$\{rest}")))
    }

    /// Whether `unc` can be opened, waiting out the SMB client's directory
    /// cache (a directory created a moment ago can be "not found" through a
    /// share while the client holds an older listing, for up to
    /// `DirectoryCacheLifetime`, 10 s by default).
    fn reachable(unc: &Path) -> bool {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
        loop {
            if std::fs::metadata(unc).is_ok() {
                return true;
            }
            if std::time::Instant::now() > deadline {
                return false;
            }
            std::thread::sleep(std::time::Duration::from_millis(250));
        }
    }

    /// Review 2a1 A I5: a file is mapped only on a volume that enforces
    /// share access, a local fixed disk; reached through a share, the same
    /// file is read into this process's memory by the safe fallback, and the
    /// bytes are the same.
    #[test]
    fn a_file_on_a_local_fixed_volume_is_mapped_and_one_on_a_share_is_read() {
        let (path, dir) = file("volume.bin", 0x2000);
        let piece = |path: &Path| vec![Piece::new(0x1_0000, 0x2000, path, 0, Permission::READ)];
        let local = PieceMemory::map(piece(&path), AddressWidth::Bits64).unwrap();
        assert_eq!(
            local.mapped_files(),
            1,
            "a local fixed disk's file is mapped"
        );
        let mut want = vec![0u8; 0x2000];
        local.read(0x1_0000, &mut want).unwrap();
        match through_the_share(&path).filter(|unc| reachable(unc)) {
            // A skip that cannot pass silently under the gate (review 2a1
            // fix-1 N4): `RDEX_REQUIRE_ADMIN_SHARE=1` makes it a failure.
            None if std::env::var("RDEX_REQUIRE_ADMIN_SHARE").as_deref() == Ok("1") => panic!(
                "RDEX_REQUIRE_ADMIN_SHARE=1 and {} is not reachable through its drive's administrative share: the share half cannot be measured",
                path.display()
            ),
            None => eprintln!(
                "{} is not reachable through its drive's administrative share here; the share half is not measured",
                path.display()
            ),
            Some(unc) => {
                let shared = PieceMemory::map(piece(&unc), AddressWidth::Bits64).unwrap();
                assert_eq!(
                    shared.mapped_files(),
                    0,
                    "{} is on a share and was mapped",
                    unc.display()
                );
                let mut got = vec![0u8; 0x2000];
                shared.read(0x1_0000, &mut got).unwrap();
                assert!(got == want, "the share's bytes differ from the file's");
                drop(shared);
            }
        }
        drop(local);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Review 2a1 A I7: the fallback reads each piece with a positioned
    /// read, so two threads touching two pieces of one file for the first
    /// time do not share a file cursor and cannot cache each other's bytes,
    /// which a cell would then serve as captured for good. 64 pieces of one
    /// local file, read by the fallback (built directly, as the test below
    /// does, so no share is needed: review 2a1 fix 1 N4), each page's bytes
    /// its own, 8 threads touching them in different orders, 20 rounds.
    #[test]
    fn concurrent_first_touches_of_one_files_pieces_read_each_its_own_bytes() {
        const PAGES: u64 = 64;
        let dir =
            std::env::temp_dir().join(format!("rdex-piece-concurrent-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("pages.bin");
        let byte = |at: u64| ((at >> 12) as u8).wrapping_mul(31) ^ (at as u8);
        let bytes: Vec<u8> = (0..PAGES * 0x1000).map(byte).collect();
        std::fs::write(&path, bytes).unwrap();
        let base = 0x10_0000u64;
        let wrong = std::sync::Mutex::new(Vec::new());
        for round in 0..20 {
            // Windows of three pages, four of them: a window straddles
            // pieces, and windows are evicted while threads read.
            let memory = fallback(
                (0..PAGES)
                    .map(|i| {
                        Piece::new(
                            base + i * 0x1000,
                            0x1000,
                            &path,
                            i * 0x1000,
                            Permission::READ,
                        )
                    })
                    .collect(),
                &path,
                PAGES * 0x1000,
                window::Windows::new(0x3000, 4),
            );
            assert_eq!(memory.mapped_files(), 0, "the fallback mapped the file");
            std::thread::scope(|scope| {
                for thread in 0..8u64 {
                    let (memory, wrong) = (&memory, &wrong);
                    scope.spawn(move || {
                        for k in 0..PAGES {
                            let page = (k * 7 + thread * 13) % PAGES;
                            let mut got = vec![0u8; 0x1000];
                            let read = memory.read(base + page * 0x1000, &mut got);
                            let want: Vec<u8> =
                                (page * 0x1000..(page + 1) * 0x1000).map(byte).collect();
                            if read.is_err() || got != want {
                                wrong.lock().unwrap().push(format!(
                                    "round {round}, thread {thread}, page {page}: {read:?}"
                                ));
                            }
                        }
                    });
                }
            });
        }
        let _ = std::fs::remove_dir_all(dir);
        let wrong = wrong.into_inner().unwrap();
        assert!(
            wrong.is_empty(),
            "{} first touches read another piece's bytes or failed:\n{}",
            wrong.len(),
            wrong.join("\n")
        );
    }

    /// Review 2a1 fix 2 m-f: one `read` across two adjacent windowed pieces,
    /// whose bytes lie out of order in the file (the second piece's first),
    /// windows smaller than a piece and only two of them: each byte is its
    /// own piece's file byte.
    #[test]
    fn one_read_across_two_adjacent_windowed_pieces_reads_each_its_own_bytes() {
        let (path, dir) = file("adjacent.bin", 0x4000);
        let base = 0x40_0000u64;
        let memory = fallback(
            vec![
                Piece::new(base, 0x1000, &path, 0x3000, Permission::READ),
                Piece::new(base + 0x1000, 0x1000, &path, 0, Permission::READ),
            ],
            &path,
            0x4000,
            window::Windows::new(0x800, 2),
        );
        let mut got = vec![0u8; 0x200];
        memory.read(base + 0xf00, &mut got).unwrap();
        let byte = |at: usize| (at as u8) ^ 0x5A;
        let want: Vec<u8> = (0x3f00..0x4000).chain(0..0x100).map(byte).collect();
        assert!(
            got == want,
            "a read across the two pieces is not their bytes"
        );
        drop(memory);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn windowed_piece_permission_spans_stop_at_subpage_edges() {
        let (path, dir) = file("permission-spans.bin", 0x1000);
        let base = 0x20_0040u64;
        let memory = fallback(
            vec![
                Piece::new(base, 0x30, &path, 0x20, Permission::READ | Permission::EXEC),
                Piece::new(base + 0x40, 0x10, &path, 0x80, Permission::empty()),
            ],
            &path,
            0x1000,
            window::Windows::new(0x1000, 2),
        );
        assert!(
            memory.find_region(base).is_none(),
            "windowed bytes are not lent"
        );
        assert!(matches!(memory.permission_span(base - 1),
            PermissionSpan::Unmapped { end } if end == base));
        assert!(matches!(memory.permission_span(base + 1),
            PermissionSpan::Mapped { end, permissions }
                if end == base + 0x30 && permissions.bits() == (Permission::READ | Permission::EXEC).bits()));
        assert!(matches!(memory.permission_span(base + 0x30),
            PermissionSpan::Unmapped { end } if end == base + 0x40));
        let denied = base + 0x40;
        assert!(matches!(memory.permission_span(denied),
            PermissionSpan::Mapped { end, permissions } if end == base + 0x50 && permissions.is_empty()));
        assert!(memory.is_mapped(denied));
        let mut bytes = [0xcc; 0x40];
        assert!(matches!(memory.materialize_run(base, &mut bytes).unwrap(),
            MaterializedRun::Mapped { len, permissions }
                if len.get() == 0x30 && permissions.bits() == (Permission::READ | Permission::EXEC).bits()));
        assert_eq!(bytes[0], 0x20 ^ 0x5a);
        assert_eq!(bytes[0x30..], [0xcc; 0x10]);
        assert!(matches!(memory.materialize_run(denied, &mut bytes),
            Err(EmulatorError::PermissionDenied { address, .. }) if address == denied));
        assert_eq!(memory.read_u8(base).unwrap(), 0x20 ^ 0x5a);
        assert!(matches!(memory.read_u8(denied),
            Err(EmulatorError::PermissionDenied { address, .. }) if address == denied));
        assert!(matches!(
            memory.permission_span(u64::MAX),
            PermissionSpan::Unknown
        ));
        drop(memory);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Review 2a1 A I7: a fallback piece whose read fails (here: the file
    /// ends before the piece does, as it would after a writer the volume did
    /// not hold off truncated it) is unreadable for good, and `stretch_at`
    /// and `permissions` say so with `read`; the reason is kept.
    /// The fetch window (task B1b) gives what `read` gives inside one piece
    /// that may be read and run, and declines across two pieces, over one
    /// without both rights, past the last, and over a piece whose read failed.
    #[test]
    fn a_fetch_window_agrees_with_read_inside_one_runnable_piece() {
        let (path, dir) = file("window.bin", 0x3000);
        let base = 0x50_0000u64;
        let rx = Permission::READ | Permission::EXEC;
        let memory = fallback(
            vec![
                Piece::new(base, 0x1000, &path, 0x2000, rx),
                Piece::new(base + 0x1000, 0x1000, &path, 0, rx),
                Piece::new(base + 0x2000, 0x1000, &path, 0x1000, Permission::READ),
            ],
            &path,
            0x3000,
            window::Windows::new(0x800, 2),
        );
        let mut fired = 0;
        for edge in [base, base + 0x1000, base + 0x2000, base + 0x3000] {
            for at in edge - 20..edge + 20 {
                for len in 1..=16u64 {
                    let last = at + len - 1;
                    // The reference for what may run is the backing's own
                    // `permissions`, which the slow fetch consults.
                    let runnable = |a: u64| memory.permissions(a).is_ok_and(|r| r.contains(rx));
                    let piece = |a: u64| (a.wrapping_sub(base)) / 0x1000;
                    let expected = (at..=last).all(runnable) && piece(at) == piece(last);
                    let mut buffer = [0xCCu8; 16];
                    let window = &mut buffer[..len as usize];
                    let got = memory.try_read_execute_window(at, window);
                    assert_eq!(got, expected, "{at:#x}+{len}");
                    if got {
                        let mut read = [0u8; 16];
                        memory.read(at, &mut read[..len as usize]).unwrap();
                        assert_eq!(*window, read[..len as usize], "{at:#x}+{len}");
                        fired += 1;
                    }
                }
            }
        }
        assert!(fired > 500, "{fired}");
        drop(memory);
        // A piece whose file is short: its read fails, and so does the window.
        let (short, short_dir) = file("window_short.bin", 0x800);
        let memory = fallback(
            vec![Piece::new(base, 0x1000, &short, 0, rx)],
            &short,
            0x1000,
            window::Windows::new(WINDOW_PAGE, WINDOW_COUNT),
        );
        let mut window = [0xCC; 8];
        assert!(!memory.try_read_execute_window(base + 0x900, &mut window));
        assert!(memory.read(base + 0x900, &mut window).is_err());
        assert!(!memory.try_read_execute_window(base, &mut window));
        drop(memory);
        let _ = std::fs::remove_dir_all(dir);
        let _ = std::fs::remove_dir_all(short_dir);
    }

    #[test]
    fn a_fallback_piece_whose_read_failed_is_absent_to_read_and_stretch_alike() {
        let (path, dir) = file("short.bin", 0x800);
        let base = 0x20_0000u64;
        let memory = fallback(
            vec![Piece::new(base, 0x1000, &path, 0, Permission::READ)],
            &path,
            0x1000,
            window::Windows::new(WINDOW_PAGE, WINDOW_COUNT),
        );
        assert!(matches!(memory.permission_span(base),
            PermissionSpan::Mapped { end, permissions }
                if end == base + 0x1000 && permissions.bits() == Permission::READ.bits()));
        assert!(
            memory.failed[0].get().is_none(),
            "metadata must not read the short file"
        );
        let mut byte = [0xCC; 1];
        assert!(matches!(memory.materialize_run(base, &mut byte),
            Err(EmulatorError::InternalError(message)) if message.contains("file ends")));
        assert_eq!(byte, [0xCC]);
        assert!(matches!(memory.materialize_run(base, &mut byte).unwrap(),
            MaterializedRun::Unmapped { len } if len.get() == 1));
        assert!(matches!(memory.read(base, &mut byte),
            Err(EmulatorError::UnmappedMemory { address, .. }) if address == base));
        assert_eq!(
            memory.stretch_at(base),
            Stretch::Absent { end: base + 0x1000 }
        );
        assert!(matches!(memory.permission_span(base),
            PermissionSpan::Unmapped { end } if end == base + 0x1000));
        assert!(!memory.is_mapped(base));
        assert!(memory.permissions(base).is_err());
        assert!(memory.find_region(base + 0x10).is_none());
        let reason = memory.failed[0].get().cloned().unwrap();
        assert!(reason.contains("file ends"), "{reason}");
        drop(memory);
        let _ = std::fs::remove_dir_all(dir);
    }
}
