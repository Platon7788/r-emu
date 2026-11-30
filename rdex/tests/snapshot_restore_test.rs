//! Task ARCH-AUDIT-2a2, step 0: a producer's edit served as the original its
//! own evidence gives (`ModulePart::restore`, `Origin::Restored`).
//!
//! * (a) a restore over a captured edit: `IMAGE` and `IMAGE_STATIC` read the
//!   restored bytes, `origin_at` says `Restored(kind)`, `CURRENT` refuses
//!   them, and the rest of the edit is still `ProducerEdit`;
//! * (b) a restore outside every edit of its kind (another kind, past the
//!   edit, empty, over another restore) is refused by `from_parts` with
//!   `RestoreOutsideEdit`.
//!
//! Synthetic and host-independent: one header page in a piece file.

#[path = "pe_fixture/mod.rs"]
mod pe_fixture;
#[path = "shared_tmp/run_directory.rs"]
mod run_directory;
#[path = "shared_tmp/mod.rs"]
#[allow(dead_code)]
mod shared_tmp;

use std::path::PathBuf;

use rdex::ProcessArchitecture;
use rdex::origin::{Origin, OriginSet, ProducerEdit, ProducerEditKind};
use rdex::piece_memory::{AddressWidth, Piece, PieceMemory};
use rdex::process_snapshot::{
    ModulePart, PieceRef, ProcessSnapshot, SnapshotParts, SnapshotRefusal,
};
use remu64::Permission;
use remu64::memory::MemoryTrait;

use pe_fixture::{Fixture, Section};

const BASE: u64 = 0x1000_0000;
const SIZE: u32 = 0x5000;
/// What the "producer" wrote into `SizeOfImage`.
const RAISED: u32 = SIZE + 0x1000;

/// The header page of an x86 fixture with `SizeOfImage` raised to
/// [`RAISED`], written to a piece file; and the RVA of `SizeOfImage`.
fn header_page(tag: &str) -> (PathBuf, u32) {
    let file = Fixture::x86()
        .image_base(BASE)
        .size_of_image(SIZE)
        .section(Section::text(vec![0xC3; 0x200]))
        .build();
    let mut page = file[..0x400].to_vec();
    page.resize(0x1000, 0);
    let e_lfanew = u32::from_le_bytes(page[0x3c..0x40].try_into().unwrap());
    let size_rva = e_lfanew + 24 + 56;
    let at = size_rva as usize;
    assert_eq!(
        u32::from_le_bytes(page[at..at + 4].try_into().unwrap()),
        SIZE,
        "the fixture's SizeOfImage"
    );
    page[at..at + 4].copy_from_slice(&RAISED.to_le_bytes());
    let dir = crate::run_directory::process_directory("snapshot-restore-").join(tag);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("header.bin");
    std::fs::write(&path, &page).unwrap();
    (path, size_rva)
}

fn parts(path: &PathBuf, module: ModulePart) -> SnapshotParts {
    let memory = PieceMemory::map(
        vec![Piece::new(BASE, 0x1000, path, 0, Permission::READ)],
        AddressWidth::Bits32,
    )
    .expect("the header page maps");
    SnapshotParts::new(ProcessArchitecture::X86, AddressWidth::Bits32)
        .memory(memory)
        .module(module)
}

fn read(snapshot: &ProcessSnapshot, set: OriginSet, addr: u64, len: usize) -> Option<Vec<u8>> {
    let mut buf = vec![0u8; len];
    snapshot.memory(set).read(addr, &mut buf).ok().map(|()| buf)
}

/// (a): the restore is served over the captured edit, by name.
#[test]
fn a_restore_over_a_captured_edit_is_served_as_restored_and_current_refuses_it() {
    let (path, size_rva) = header_page("a");
    // The edit covers SizeOfImage and the 4 bytes after it (SizeOfHeaders,
    // which the producer did not change): the restore is the first half.
    let module = ModulePart::new(BASE, u64::from(SIZE), "m.dll")
        .edit(ProducerEdit::new(
            size_rva,
            8,
            ProducerEditKind::SizeOfImage,
        ))
        .restore(
            size_rva,
            PieceRef::bytes(SIZE.to_le_bytes().to_vec()),
            ProducerEditKind::SizeOfImage,
        );
    let snapshot = ProcessSnapshot::from_parts(parts(&path, module)).expect("the parts");
    let at = BASE + u64::from(size_rva);
    let span = snapshot.origin_at(at);
    assert_eq!(
        span.origin,
        Origin::Restored(ProducerEditKind::SizeOfImage),
        "{span:x?}"
    );
    assert_eq!((span.start, span.end), (at, at + 4), "{span:x?}");
    for set in [OriginSet::IMAGE_STATIC, OriginSet::IMAGE] {
        assert_eq!(
            read(&snapshot, set, at, 4),
            Some(SIZE.to_le_bytes().to_vec()),
            "{set:?} reads the restored SizeOfImage"
        );
    }
    assert_eq!(
        read(&snapshot, OriginSet::CURRENT, at, 4),
        None,
        "CURRENT refuses a restored byte: the process held the producer's value"
    );
    // The rest of the edit is the producer's, as before.
    let rest = snapshot.origin_at(at + 4);
    assert_eq!(
        rest.origin,
        Origin::ProducerEdit(ProducerEditKind::SizeOfImage),
        "{rest:x?}"
    );
    assert_eq!((rest.start, rest.end), (at + 4, at + 8), "{rest:x?}");
    // A read across the restore and the captured bytes before it: the
    // restore's bytes, the captured ones around them.
    let wide = read(&snapshot, OriginSet::IMAGE, at - 4, 12).expect("IMAGE reads across");
    assert_eq!(&wide[4..8], &SIZE.to_le_bytes(), "the restored word");
    let raw = std::fs::read(&path).unwrap();
    let off = size_rva as usize;
    assert_eq!(
        &wide[..4],
        &raw[off - 4..off],
        "the captured bytes before it"
    );
    assert_eq!(
        &wide[8..],
        &raw[off + 4..off + 8],
        "the edit's captured tail"
    );
    // `stretch_at` and `origin_at` agree: Held under IMAGE, Absent under
    // CURRENT, ending at the restore's end.
    assert!(matches!(
        snapshot.memory(OriginSet::IMAGE).stretch_at(at),
        remu64::memory::Stretch::Held { end } if end == at + 4
    ));
    assert!(matches!(
        snapshot.memory(OriginSet::CURRENT).stretch_at(at),
        remu64::memory::Stretch::Absent { end } if end == at + 4
    ));
}

/// (b): every restore that is not inside an edit of its kind is refused.
#[test]
fn a_restore_outside_every_edit_of_its_kind_is_refused_by_name() {
    let (path, size_rva) = header_page("b");
    let word = || PieceRef::bytes(SIZE.to_le_bytes().to_vec());
    let edited = || {
        ModulePart::new(BASE, u64::from(SIZE), "m.dll").edit(ProducerEdit::new(
            size_rva,
            4,
            ProducerEditKind::SizeOfImage,
        ))
    };
    let cases: Vec<(&str, ModulePart, u32, u32)> = vec![
        (
            "another kind",
            edited().restore(size_rva, word(), ProducerEditKind::Checksum),
            size_rva,
            4,
        ),
        (
            "past the edit",
            edited().restore(size_rva + 2, word(), ProducerEditKind::SizeOfImage),
            size_rva + 2,
            4,
        ),
        (
            "no edit at all",
            ModulePart::new(BASE, u64::from(SIZE), "m.dll").restore(
                size_rva,
                word(),
                ProducerEditKind::SizeOfImage,
            ),
            size_rva,
            4,
        ),
        (
            "empty",
            edited().restore(
                size_rva,
                PieceRef::bytes(Vec::new()),
                ProducerEditKind::SizeOfImage,
            ),
            size_rva,
            0,
        ),
        (
            "over another restore",
            edited()
                .restore(size_rva, word(), ProducerEditKind::SizeOfImage)
                .restore(
                    size_rva + 2,
                    PieceRef::bytes(vec![0, 0]),
                    ProducerEditKind::SizeOfImage,
                ),
            size_rva + 2,
            2,
        ),
    ];
    let mut wrong = Vec::new();
    for (name, module, rva, len) in cases {
        match ProcessSnapshot::from_parts(parts(&path, module)) {
            Err(SnapshotRefusal::RestoreOutsideEdit {
                base,
                rva: got_rva,
                len: got_len,
                ..
            }) if base == BASE && got_rva == rva && got_len == len => {}
            Err(other) => wrong.push(format!("{name}: refused as {other}")),
            Ok(_) => wrong.push(format!("{name}: accepted")),
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    // The control: inside an edit of its kind, accepted.
    assert!(
        ProcessSnapshot::from_parts(parts(
            &path,
            edited().restore(size_rva, word(), ProducerEditKind::SizeOfImage)
        ))
        .is_ok()
    );
}

#[test]
fn restore_containment_matches_a_single_edit_not_the_union() {
    use ProducerEditKind::{Checksum, SizeOfImage};
    let edits = [
        (9u32, 2u32, SizeOfImage),
        (4, 3, Checksum),
        (1, 3, Checksum),
    ];
    for at in 0..=12 {
        for len in 0..=5 {
            for kind in [Checksum, SizeOfImage] {
                let fits = len > 0
                    && edits
                        .iter()
                        .any(|&(start, n, k)| k == kind && start <= at && at + len <= start + n);
                let module = edits
                    .iter()
                    .fold(ModulePart::new(BASE, 16, "model"), |m, &(s, n, k)| {
                        m.edit(ProducerEdit::new(s, n, k))
                    })
                    .restore(at, PieceRef::bytes(vec![0; len as usize]), kind);
                let actual = ProcessSnapshot::from_parts(
                    SnapshotParts::new(ProcessArchitecture::X86, AddressWidth::Bits32)
                        .module(module),
                );
                match actual {
                    Ok(_) if fits => {}
                    Err(SnapshotRefusal::RestoreOutsideEdit {
                        base, rva, len: n, ..
                    }) if !fits && (base, rva, n) == (BASE, at, len) => {}
                    other => {
                        panic!("restore {at}+{len} {kind:?}, expected fits={fits}, got {other:?}")
                    }
                }
            }
        }
    }
}

/// A covering edit is evidence only on the captured part. In a hole its
/// own two boundaries do not constrain the answer, but its neighbours do.
/// This table is stated directly rather than derived by the search we test.
#[test]
fn sparse_edits_keep_the_origin_and_both_public_span_bounds() {
    use Origin::{Captured, FileNotSearchedYet as Hole, ProducerEdit as Edited, Restored};
    use ProducerEditKind::{Checksum, EntryPoint, ImageBase, SizeOfImage};
    let path =
        crate::run_directory::process_directory("snapshot-restore-").join("origin-bytes.bin");
    std::fs::write(&path, (0u8..36).collect::<Vec<_>>()).unwrap();
    let width = AddressWidth::Bits32;
    let memory = PieceMemory::map(
        [(2, 4), (11, 5), (21, 3), (28, 8)]
            .into_iter()
            .map(|(start, len)| Piece::new(BASE + start, len, &path, start, Permission::READ))
            .collect(),
        width,
    )
    .unwrap();
    let mut module = ModulePart::new(BASE, 26, "synthetic");
    for (start, len, kind) in [
        (12, 2, ImageBase),
        (22, 2, SizeOfImage),
        (4, 4, Checksum),
        (16, 2, Checksum),
        (9, 1, EntryPoint),
        (1, 3, SizeOfImage),
    ] {
        module = module.edit(ProducerEdit::new(start, len, kind));
    }
    module = module
        .restore(13, PieceRef::bytes([0xaa]), ImageBase)
        .restore(5, PieceRef::bytes([0xbb, 0xcc]), Checksum);
    let snapshot = ProcessSnapshot::from_parts(
        SnapshotParts::new(ProcessArchitecture::X86, width)
            .memory(memory)
            .module(ModulePart::new(BASE + 32, 2, "second"))
            .module(module),
    )
    .unwrap();
    let rows = [
        // Queries, expected start/end, expected origin (offsets relative to BASE).
        (0..1, 0, 1, Hole),
        (1..2, 0, 2, Hole),
        (2..4, 2, 4, Edited(SizeOfImage)),
        (4..5, 4, 5, Edited(Checksum)),
        (5..6, 5, 6, Restored(Checksum)),
        (6..8, 6, 9, Hole),
        (8..9, 8, 9, Hole),
        (9..10, 8, 11, Hole),
        (10..11, 10, 11, Hole),
        (11..12, 11, 12, Captured),
        (12..13, 12, 13, Edited(ImageBase)),
        (13..14, 13, 14, Restored(ImageBase)),
        (14..16, 14, 16, Captured),
        (16..18, 16, 21, Hole),
        (18..21, 18, 21, Hole),
        (21..22, 21, 22, Captured),
        (22..24, 22, 24, Edited(SizeOfImage)),
        (24..26, 24, 26, Hole),
    ];
    for (offsets, lo, hi, origin) in rows {
        for off in offsets {
            let s = snapshot.origin_at_if_searched(BASE + off);
            assert_eq!(
                (s.origin, s.start, s.end, s.module),
                (origin, BASE + lo, BASE + hi, Some(BASE)),
                "offset {off}"
            );
        }
    }
    // One captured range crosses both ends of a second module with no edits.
    for (lo, hi, origin, module) in [
        (26, 28, Origin::Unknown, None),
        (28, 32, Captured, None),
        (32, 34, Captured, Some(BASE + 32)),
        (34, 36, Captured, None),
    ] {
        for off in lo..hi {
            let s = snapshot.origin_at_if_searched(BASE + off);
            assert_eq!(
                (s.origin, s.start, s.end, s.module),
                (origin, BASE + lo, BASE + hi, module)
            );
        }
    }
    // Querying without a file search above did not resolve the holes.
    // The cross-capture restore supplies only its one captured byte.
    let view = snapshot.memory(OriginSet::IMAGE);
    assert_eq!(view.read_u8(BASE + 5).unwrap(), 0xbb);
    assert!(view.read_u8(BASE + 6).is_err());
    assert_eq!(snapshot.origin_at(BASE + 6).origin, Origin::NoFile);
    assert_eq!(view.read_u8(BASE + 13).unwrap(), 0xaa);
    assert!(
        snapshot
            .memory(OriginSet::CURRENT)
            .read_u8(BASE + 13)
            .is_err()
    );
}
