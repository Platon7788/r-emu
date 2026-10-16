//! Captured memory as pieces of files, mapped (task ARCH-AUDIT-2a1, VectRE
//! request R37.1): a producer that keeps a process's memory in files — a
//! dumper's folder of regions, the live reads of the cross-capture oracle —
//! hands [`PieceMemory::map`] a list of [`Piece`]s, and gets one read-only
//! [`MemoryTrait`] that is `Send + Sync` and whose bytes live in the OS page
//! cache, not in this process's private memory.
//!
//! # Why mapped
//!
//! VectRE measured the safe alternative — reading each piece through a
//! window into private memory — at +1172 MiB private on a full scan of a
//! 1.2 GB dumper folder (AdenLand, 3,930 regions). Mapping is what R37.1
//! asks for; the measurement on this host is in the task's report.
//!
//! # The one `unsafe`
//!
//! `memmap2::Mmap::map` is the second `#[expect(unsafe_code)]` of `rdex`;
//! its argument is beside it ([`Mapping::open`]) and rests on three facts
//! of the host, each measured by a test against the OS
//! (`tests/piece_memory_share_mode.rs`): a deny-write open is refused while
//! any handle holds write access; a write open is refused while ours lives;
//! and a writable section object or view whose handles are closed still
//! blocks the deny-write open.
//!
//! # Other hosts
//!
//! Share modes are a Windows facility. Elsewhere (the owner's ruling Q7,
//! 2026-10-16) a piece is read whole into this process's memory on its first
//! touch and kept: no `unsafe`, at the cost the mapping avoids.

use std::path::{Path, PathBuf};

use remu64::memory::{MemoryRegionMut, MemoryRegionRef, MemoryTrait, Stretch};
use remu64::{AccessKind, EmulatorError, Permission};

use crate::limits::MAX_SNAPSHOT_PIECES;

/// The address width a snapshot's addresses, and its pieces, are held to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub enum AddressWidth {
    /// A 32-bit process, or the 32-bit view of a WoW64 one: every address
    /// below 2^32.
    Bits32,
    /// A 64-bit process: every address below 2^57, the user half of an
    /// address space with five-level paging (the owner's ruling Q6,
    /// 2026-10-16), which holds every real capture.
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

/// Pieces of files, mapped, as one read-only `MemoryTrait + Send + Sync`.
/// Between pieces, `Stretch::Absent`. A piece's bytes live in the OS page
/// cache, not in this process's private memory (on Windows; see the module
/// documentation for other hosts).
pub struct PieceMemory {
    /// Sorted by base, not overlapping.
    pieces: Vec<Piece>,
    /// Per piece (same order), the mapping that holds it.
    mapping_of: Vec<usize>,
    /// One per distinct file.
    mappings: Vec<Mapping>,
    /// Other hosts: per piece (same order), its bytes once first touched.
    #[cfg(not(windows))]
    cells: Vec<std::sync::OnceLock<Option<Vec<u8>>>>,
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
    /// Validates all pieces, then opens and maps every file. A failure
    /// refuses the whole set (no partial memory), naming the first piece by
    /// its index as handed in. The pieces need not be sorted; they are
    /// sorted here.
    ///
    /// The checks, in order: the count against [`MAX_SNAPSHOT_PIECES`]
    /// (before anything is reserved), each piece empty or past the width, two
    /// pieces overlapping, then per distinct file: opened (refused if
    /// another handle writes it), long enough for every piece it holds,
    /// mapped.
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
        let mut files: Vec<(&Path, usize)> = Vec::new();
        let mut mapping_of_original = vec![0usize; pieces.len()];
        for (index, piece) in pieces.iter().enumerate() {
            match files
                .iter()
                .position(|(path, _)| *path == piece.file.as_path())
            {
                Some(at) => mapping_of_original[index] = at,
                None => {
                    mapping_of_original[index] = files.len();
                    files.push((piece.file.as_path(), index));
                }
            }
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
            #[cfg(not(windows))]
            cells: (0..order.len())
                .map(|_| std::sync::OnceLock::new())
                .collect(),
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

    /// The bytes of piece `index`, or `None` when the fallback could not
    /// read them (other hosts only; see [`Mapping`]).
    fn bytes_of(&self, index: usize) -> Option<&[u8]> {
        let piece = &self.pieces[index];
        let mapping = &self.mappings[self.mapping_of[index]];
        #[cfg(windows)]
        return mapping.bytes(piece.offset, piece.len);
        #[cfg(not(windows))]
        return self.cells[index]
            .get_or_init(|| mapping.read(piece.offset, piece.len))
            .as_deref();
    }
}

impl MemoryTrait for PieceMemory {
    fn find_region(&self, addr: u64) -> Option<MemoryRegionRef<'_>> {
        let index = self.piece_at(addr)?;
        let piece = &self.pieces[index];
        let bytes = self.bytes_of(index)?;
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

    /// `Held` to the piece's end over a piece, `Absent` to the next piece's
    /// base between pieces. Reads nothing.
    fn stretch_at(&self, addr: u64) -> Stretch {
        let next = self.pieces.partition_point(|piece| piece.base <= addr);
        if let Some(index) = next.checked_sub(1)
            && addr < self.pieces[index].end()
        {
            return Stretch::Held {
                end: self.pieces[index].end(),
            };
        }
        Stretch::Absent {
            end: self.pieces.get(next).map_or(u64::MAX, |piece| piece.base),
        }
    }

    fn permissions(&self, addr: u64) -> remu64::Result<Permission> {
        match self.piece_at(addr) {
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

/// One file, open and mapped (Windows), or open (other hosts, where each
/// piece is read on its first touch, [`PieceMemory`]'s cells). The map is
/// declared before the file, so it is dropped first: the handle outlives
/// the view (point 2 of the argument in [`Mapping::open`]).
struct Mapping {
    /// `None` for a file of no bytes, which holds no piece and which the host
    /// cannot map.
    #[cfg(windows)]
    map: Option<memmap2::Mmap>,
    /// Kept open for the mapping's life: on Windows the share mode it was
    /// opened with is what excludes every writer; elsewhere it is what the
    /// first touch of a piece reads.
    #[cfg_attr(
        windows,
        expect(
            dead_code,
            reason = "held, never read: the share mode it was opened with is the invariant"
        )
    )]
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
        if len == 0 {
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
        //    references). The OS upholds it; each of these facts is measured
        //    against the host by `tests/piece_memory_share_mode.rs` (task
        //    ARCH-AUDIT-2a1 step 0: (a), (b), (c) and (c') refused with error
        //    32, a read-only section's control opened).
        // 2. Our handle outlives the map: `file` is stored beside the map in
        //    this private struct, declared after it, so it is dropped after
        //    it, and no accessor hands either out. This module upholds it.
        // 3. Truncating a mapped file fails on Windows (ERROR_USER_MAPPED_FILE);
        //    point 1 already excludes the writer that would try. The OS
        //    upholds it.
        // 4. No `&'static [u8]` escapes: the map's bytes are reached only
        //    through `bytes`, whose slice is tied to `&self`, and
        //    `MemoryTrait::find_region` returns `MemoryRegionRef<'_>`, tied to
        //    `&self` by the trait's own signature.
        #[expect(
            unsafe_code,
            reason = "memmap2::Mmap::map: R37.1 asks for page-cache-backed pieces; the safe windowed read costs +1172 MiB private (VectRE, measured); the SAFETY comment above is the argument, and tests/piece_memory_share_mode.rs measures its OS facts"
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

    /// `len` bytes at `offset` of the mapped file.
    #[cfg(windows)]
    fn bytes(&self, offset: u64, len: u64) -> Option<&[u8]> {
        let from = usize::try_from(offset).ok()?;
        let to = usize::try_from(offset.checked_add(len)?).ok()?;
        self.map.as_ref()?.get(from..to)
    }

    /// `len` bytes at `offset` of the file, read now. `None` when the read
    /// fails or comes up short (the file changed: share modes do not exist
    /// here).
    #[cfg(not(windows))]
    fn read(&self, offset: u64, len: u64) -> Option<Vec<u8>> {
        use std::io::{Read, Seek, SeekFrom};
        let mut file = &self.file;
        file.seek(SeekFrom::Start(offset)).ok()?;
        let mut bytes = Vec::new();
        file.take(len).read_to_end(&mut bytes).ok()?;
        (bytes.len() as u64 == len).then_some(bytes)
    }
}

/// `PieceMemory` crosses threads and lives in shared state: pinned here, at
/// compile time.
const _: () = {
    const fn assert_send_sync<T: Send + Sync + 'static>() {}
    assert_send_sync::<PieceMemory>();
};

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    /// A file of `len` bytes, byte `i` being `i ^ 0x5A`, in a directory of
    /// this process under the host's temp directory, and the directory.
    fn file(name: &str, len: usize) -> (PathBuf, PathBuf) {
        let dir = std::env::temp_dir().join(format!("rdex-piece-volume-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(name);
        let bytes: Vec<u8> = (0..len).map(|i| (i as u8) ^ 0x5A).collect();
        std::fs::write(&path, bytes).unwrap();
        (path, dir)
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
}
