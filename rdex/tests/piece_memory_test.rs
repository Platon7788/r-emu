//! `PieceMemory` (task ARCH-AUDIT-2a1, VectRE request R37.1): one red test per
//! refusal, the soundness argument of its mapping through the door itself,
//! and the memory it answers.
//!
//! The OS facts the argument rests on are measured apart, without
//! `PieceMemory`, by `piece_memory_share_mode.rs`; here the same writers are
//! put in front of `PieceMemory::map`, which must refuse them by code.

#[path = "shared_tmp/run_directory.rs"]
mod run_directory;
#[path = "shared_tmp/mod.rs"]
mod shared_tmp;

use std::io::Write;
use std::path::{Path, PathBuf};

use rdex::piece_memory::{AddressWidth, Piece, PieceMemory, PieceRefusal};
use remu64::Permission;
use remu64::memory::{MemoryTrait, Stretch};

/// A file of `len` bytes, byte `i` being `seed ^ i`, under this process's
/// run directory.
fn file(name: &str, len: usize, seed: u8) -> PathBuf {
    let dir = crate::run_directory::process_directory("piece-memory-");
    let path = dir.join(name);
    let bytes: Vec<u8> = (0..len).map(|i| seed ^ (i as u8)).collect();
    let mut file = std::fs::File::create(&path).expect("creating a piece file");
    file.write_all(&bytes).expect("writing a piece file");
    path
}

fn piece(base: u64, len: u64, path: &Path, offset: u64) -> Piece {
    Piece::new(base, len, path, offset, Permission::READ)
}

#[test]
fn two_pieces_sharing_an_address_are_refused_by_index() {
    let path = file("overlap.bin", 0x3000, 1);
    let pieces = vec![
        piece(0x10_2000, 0x1000, &path, 0),
        piece(0x10_0000, 0x2800, &path, 0),
    ];
    let refusal = PieceMemory::map(pieces, AddressWidth::Bits64).unwrap_err();
    assert!(
        matches!(
            refusal,
            PieceRefusal::Overlap {
                first: 1,
                second: 0,
                at: 0x10_2000,
                ..
            }
        ),
        "{refusal:?}"
    );
    assert_eq!(refusal.code(), "PE0270");
}

#[test]
fn a_piece_past_the_address_width_or_overflowing_is_refused() {
    let path = file("wide.bin", 0x2000, 2);
    let refusal = PieceMemory::map(
        vec![piece(0xffff_f000, 0x2000, &path, 0)],
        AddressWidth::Bits32,
    )
    .unwrap_err();
    assert!(
        matches!(
            refusal,
            PieceRefusal::BeyondAddressWidth {
                piece: 0,
                end: 0x1_0000_1000,
                width: AddressWidth::Bits32,
                ..
            }
        ),
        "{refusal:?}"
    );
    assert_eq!(refusal.code(), "PE0271");
    let overflowing = PieceMemory::map(
        vec![piece(u64::MAX - 0xfff, 0x2000, &path, 0)],
        AddressWidth::Bits64,
    )
    .unwrap_err();
    assert!(
        matches!(overflowing, PieceRefusal::BeyondAddressWidth { piece: 0, end, .. } if end == u128::from(u64::MAX) + 0x1001),
        "{overflowing:?}"
    );
    let past_57 = PieceMemory::map(
        vec![piece((1 << 57) - 0x1000, 0x2000, &path, 0)],
        AddressWidth::Bits64,
    )
    .unwrap_err();
    assert!(
        matches!(past_57, PieceRefusal::BeyondAddressWidth { .. }),
        "{past_57:?}"
    );
    // At the bound exactly: held.
    let at_bound = PieceMemory::map(
        vec![piece((1 << 57) - 0x2000, 0x2000, &path, 0)],
        AddressWidth::Bits64,
    );
    assert!(at_bound.is_ok(), "{at_bound:?}");
}

#[test]
fn an_empty_piece_is_refused() {
    let path = file("empty.bin", 0x100, 3);
    let refusal = PieceMemory::map(
        vec![piece(0x1000, 0x10, &path, 0), piece(0x2000, 0, &path, 0)],
        AddressWidth::Bits64,
    )
    .unwrap_err();
    assert!(
        matches!(refusal, PieceRefusal::Empty { piece: 1, .. }),
        "{refusal:?}"
    );
    assert_eq!(refusal.code(), "PE0272");
}

#[test]
fn a_missing_file_is_refused_with_the_os_error() {
    let dir = crate::run_directory::process_directory("piece-memory-");
    let path = dir.join("no-such-piece.bin");
    let refusal =
        PieceMemory::map(vec![piece(0x1000, 0x10, &path, 0)], AddressWidth::Bits64).unwrap_err();
    assert!(
        matches!(&refusal, PieceRefusal::FileMissing { piece: 0, path: at, error, .. } if at == &path && !error.is_empty()),
        "{refusal:?}"
    );
    assert_eq!(refusal.code(), "PE0273");
}

#[test]
fn a_piece_past_its_files_end_is_refused() {
    let path = file("short.bin", 0x1000, 4);
    let refusal = PieceMemory::map(
        vec![piece(0x1000, 0x800, &path, 0x900)],
        AddressWidth::Bits64,
    )
    .unwrap_err();
    assert!(
        matches!(
            &refusal,
            PieceRefusal::FileShort {
                piece: 0,
                path: at,
                file_len: 0x1000,
                needed: 0x1100,
                ..
            } if at == &path
        ),
        "{refusal:?}"
    );
    assert_eq!(refusal.code(), "PE0274");
}

#[test]
fn more_pieces_than_the_ceiling_are_refused_before_any_is_opened() {
    let limit = rdex::limits::MAX_SNAPSHOT_PIECES;
    let dir = crate::run_directory::process_directory("piece-memory-");
    // No file exists: a refusal that opened one would be `FileMissing`.
    let path = dir.join("never-opened.bin");
    let pieces: Vec<Piece> = (0..=limit as u64)
        .map(|i| piece(i * 0x1000, 0x1000, &path, 0))
        .collect();
    let refusal = PieceMemory::map(pieces, AddressWidth::Bits64).unwrap_err();
    assert!(
        matches!(refusal, PieceRefusal::TooMany { count, limit: l, .. } if count == limit + 1 && l == limit),
        "{refusal:?}"
    );
    assert_eq!(refusal.code(), "PE0276");
}

/// The pieces answer their files' bytes at their bases, with their own
/// permissions; between pieces `stretch_at` is `Absent` up to the next one,
/// and a read there fails.
#[test]
fn pieces_answer_their_bytes_and_the_space_between_them_is_absent() {
    let a = file("a.bin", 0x3000, 0x10);
    let b = file("b.bin", 0x1000, 0x20);
    let pieces = vec![
        Piece::new(0x7000, 0x800, &b, 0x100, Permission::READ),
        Piece::new(
            0x1000,
            0x1000,
            &a,
            0x2000,
            Permission::READ | Permission::EXEC,
        ),
        Piece::new(0x2000, 0x1000, &a, 0, Permission::READ | Permission::WRITE),
    ];
    let memory = PieceMemory::map(pieces, AddressWidth::Bits64).expect("the pieces map");
    assert_eq!(
        memory.pieces().iter().map(|p| p.base).collect::<Vec<_>>(),
        [0x1000, 0x2000, 0x7000],
        "sorted by base"
    );
    let mut bytes = [0u8; 4];
    memory.read(0x1000, &mut bytes).unwrap();
    assert_eq!(bytes, [0x10, 0x11, 0x12, 0x13]);
    memory.read(0x1ffe, &mut bytes).unwrap();
    // 0x1ffe..0x2000 is piece 2 at offset 0x2ffe of a; 0x2000.. piece 3 at 0.
    assert_eq!(bytes, [0x10 ^ 0xfe, 0x10 ^ 0xff, 0x10, 0x10 ^ 1]);
    memory.read(0x7000, &mut bytes).unwrap();
    assert_eq!(bytes, [0x20, 0x21, 0x22, 0x23]);
    assert_eq!(
        memory.permissions(0x1000).unwrap().bits(),
        (Permission::READ | Permission::EXEC).bits()
    );
    assert_eq!(memory.stretch_at(0x1800), Stretch::Held { end: 0x2000 });
    assert_eq!(memory.stretch_at(0x3000), Stretch::Absent { end: 0x7000 });
    assert_eq!(memory.stretch_at(0x0), Stretch::Absent { end: 0x1000 });
    assert_eq!(memory.stretch_at(0x7800), Stretch::Absent { end: u64::MAX });
    assert!(memory.read(0x3000, &mut bytes).is_err());
    assert!(
        memory.read(0x2ffe, &mut bytes).is_err(),
        "a read running into a hole fails"
    );
}

/// `MAX_SNAPSHOT_PIECES`' documentation states a `Piece` is 64 bytes on x64.
#[cfg(target_pointer_width = "64")]
#[test]
fn a_piece_is_the_size_the_ceilings_documentation_states() {
    assert_eq!(std::mem::size_of::<Piece>(), 64);
}

#[test]
fn piece_memory_is_send_and_sync_and_static() {
    fn holds<T: Send + Sync + 'static>() {}
    holds::<PieceMemory>();
}

/// The fallback reads a piece on its first touch, safely: the file's
/// `unsafe` blocks are the Windows mapping, in the Windows `open`, and the
/// Windows volume query that decides whether it maps (fix round 1), inside
/// the `#[cfg(windows)]` module `volume`.
#[test]
fn the_unsafe_of_piece_memory_is_the_windows_mapping_and_its_volume_query() {
    let source =
        std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("src/piece_memory.rs"))
            .expect("piece_memory.rs");
    let blocks: Vec<usize> = source.match_indices("unsafe {").map(|(at, _)| at).collect();
    assert_eq!(blocks.len(), 2, "two unsafe blocks: {blocks:?}");
    let before = &source[..blocks[0]];
    let open = before
        .rfind("fn open(")
        .expect("the first unsafe block is inside an `open`");
    let attribute = before[..open]
        .rfind("#[cfg(")
        .expect("`open` carries a cfg");
    assert!(
        before[attribute..open].starts_with("#[cfg(windows)]"),
        "the unsafe block's `open` is not the Windows one: {}",
        &before[attribute..open]
    );
    let before = &source[..blocks[1]];
    let module = before
        .rfind("mod volume {")
        .expect("the second unsafe block is inside `mod volume`");
    assert!(
        before[..module].trim_end().ends_with("#[cfg(windows)]"),
        "`mod volume` is not Windows-only"
    );
    assert!(
        before[module..].contains("fn is_local_fixed_disk("),
        "the second unsafe block is not the volume query"
    );
}

#[cfg(windows)]
mod windows {
    use super::*;
    use std::ffi::c_void;
    use std::fs::OpenOptions;
    use std::os::windows::io::AsRawHandle;

    const PAGE_READWRITE: u32 = 0x04;
    const FILE_MAP_WRITE: u32 = 0x2;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn CreateFileMappingW(
            file: *mut c_void,
            attributes: *const c_void,
            protect: u32,
            size_high: u32,
            size_low: u32,
            name: *const u16,
        ) -> *mut c_void;
        fn MapViewOfFile(
            mapping: *mut c_void,
            access: u32,
            offset_high: u32,
            offset_low: u32,
            bytes: usize,
        ) -> *mut c_void;
        fn UnmapViewOfFile(base: *const c_void) -> i32;
        fn CloseHandle(handle: *mut c_void) -> i32;
    }

    #[test]
    fn a_file_another_handle_writes_is_refused_not_mapped() {
        let path = file("held.bin", 0x1000, 5);
        let writer = OpenOptions::new().write(true).open(&path).unwrap();
        let refusal = PieceMemory::map(vec![piece(0x1000, 0x100, &path, 0)], AddressWidth::Bits64)
            .unwrap_err();
        assert!(
            matches!(&refusal, PieceRefusal::FileHeldForWriting { piece: 0, path: at, .. } if at == &path),
            "{refusal:?}"
        );
        assert_eq!(refusal.code(), "PE0275");
        drop(writer);
        assert!(
            PieceMemory::map(vec![piece(0x1000, 0x100, &path, 0)], AddressWidth::Bits64).is_ok()
        );
    }

    /// (b): while the map lives, the file cannot be opened for writing,
    /// truncated or deleted.
    #[test]
    fn while_the_map_lives_no_write_open_succeeds() {
        let path = file("mapped.bin", 0x1000, 6);
        let memory =
            PieceMemory::map(vec![piece(0x1000, 0x1000, &path, 0)], AddressWidth::Bits64).unwrap();
        let write = OpenOptions::new().write(true).open(&path);
        assert_eq!(
            write.as_ref().err().and_then(|e| e.raw_os_error()),
            Some(32),
            "{write:?}"
        );
        let truncate = std::fs::File::create(&path);
        assert!(truncate.is_err(), "{truncate:?}");
        let delete = std::fs::remove_file(&path);
        assert!(delete.is_err(), "{delete:?}");
        let mut bytes = [0u8; 2];
        memory.read(0x1000, &mut bytes).unwrap();
        assert_eq!(bytes, [6, 7]);
        drop(memory);
        assert!(OpenOptions::new().write(true).open(&path).is_ok());
    }

    /// (c): a writable section object whose file handle was closed, and a
    /// writable view whose handles were all closed, are refused by the door.
    #[test]
    fn a_writable_section_or_view_left_behind_is_refused() {
        for with_view in [false, true] {
            let path = file(&format!("section-{with_view}.bin"), 0x1000, 7);
            let writer = OpenOptions::new()
                .read(true)
                .write(true)
                .open(&path)
                .unwrap();
            // SAFETY: test code; a live file handle.
            let mapping = unsafe {
                CreateFileMappingW(
                    writer.as_raw_handle(),
                    std::ptr::null(),
                    PAGE_READWRITE,
                    0,
                    0,
                    std::ptr::null(),
                )
            };
            assert!(!mapping.is_null(), "{}", std::io::Error::last_os_error());
            let view = if with_view {
                // SAFETY: test code; a live section handle of one page.
                let view = unsafe { MapViewOfFile(mapping, FILE_MAP_WRITE, 0, 0, 0) };
                assert!(!view.is_null(), "{}", std::io::Error::last_os_error());
                // SAFETY: test code; the handle this test opened.
                unsafe { CloseHandle(mapping) };
                Some(view)
            } else {
                None
            };
            drop(writer);
            let refusal =
                PieceMemory::map(vec![piece(0x1000, 0x100, &path, 0)], AddressWidth::Bits64);
            match view {
                // SAFETY: test code; the view mapped above.
                Some(view) => unsafe {
                    UnmapViewOfFile(view);
                },
                // SAFETY: test code; the handle this test opened.
                None => unsafe {
                    CloseHandle(mapping);
                },
            }
            assert!(
                matches!(refusal, Err(PieceRefusal::FileHeldForWriting { .. })),
                "with_view {with_view}: {refusal:?}"
            );
        }
    }
}

/// Review 2a1 A I6: files are deduplicated by hash, not by comparing each
/// piece's path with every file seen so far. 20,000 pieces, each naming a
/// file of its own (the dumper folder's layout, one file per region), none
/// of which exists: the refusal names the first after the deduplication, and
/// the quadratic deduplication took tens of seconds to get there.
#[test]
fn twenty_thousand_one_file_pieces_are_deduplicated_in_linear_time() {
    let dir = crate::run_directory::process_directory("piece-memory-");
    let pieces: Vec<Piece> = (0..20_000u64)
        .map(|i| {
            piece(
                i * 0x1000,
                0x1000,
                &dir.join(format!("region_{i:08x}.bin")),
                0,
            )
        })
        .collect();
    let started = std::time::Instant::now();
    let refusal = PieceMemory::map(pieces, AddressWidth::Bits64).unwrap_err();
    let took = started.elapsed();
    assert!(
        matches!(refusal, PieceRefusal::FileMissing { piece: 0, .. }),
        "{refusal:?}"
    );
    assert!(
        took < std::time::Duration::from_secs(5),
        "20,000 one-file pieces took {took:?} to reach the first open"
    );
}
