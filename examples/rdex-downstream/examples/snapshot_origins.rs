//! Read the supplied 16-letter synthetic capture. No live process or image file is required.
use rdex::{
    ProcessArchitecture,
    facts::{MemoryTrait, Permission, Stretch},
    origin::{Origin, OriginSet, ProducerEdit, ProducerEditKind},
    piece_memory::{AddressWidth, Piece, PieceMemory},
    process_snapshot::{ModulePart, PieceRef, ProcessSnapshot, SnapshotParts, SnapshotRefusal},
};
use std::{error::Error, path::PathBuf};

fn main() -> Result<(), Box<dyn Error>> {
    let mut args = std::env::args_os().skip(1);
    let (Some(path), None) = (args.next(), args.next()) else {
        return Err("usage: snapshot_origins snapshot.txt".into());
    };
    const BASE: u64 = 0x10000;
    let width = AddressWidth::Bits32;
    let memory = PieceMemory::map(
        vec![Piece::new(
            BASE,
            16,
            PathBuf::from(path),
            0,
            Permission::READ,
        )],
        width,
    )?;
    let parts = SnapshotParts::new(ProcessArchitecture::X86, width).memory(memory);
    let size = ProducerEditKind::SizeOfImage;
    let sum = ProducerEditKind::Checksum;
    // Metadata in deliberately non-address order, including two restores in a single edit.
    let module = ModulePart::new(BASE, 16, "synthetic")
        .edit(ProducerEdit::new(6, 3, sum))
        .edit(ProducerEdit::new(2, 4, size))
        .restore(6, PieceRef::bytes(*b"GH"), sum)
        .restore(4, PieceRef::bytes(*b"EF"), size)
        .restore(2, PieceRef::bytes(*b"C"), size);
    let snapshot = ProcessSnapshot::from_parts(parts.module(module))?;
    let current = snapshot.memory(OriginSet::CURRENT);
    let mut bytes = [0u8; 16];
    snapshot.memory(OriginSet::IMAGE).read(BASE, &mut bytes)?;
    let captured = current.read_u8(BASE + 9)?;
    if bytes != *b"abCdEFGHijklmnop" || captured != b'j' {
        return Err("wrong image bytes or captured byte".into());
    }
    let span = snapshot.origin_at(BASE + 4);
    if span.origin != Origin::Restored(size)
        || (span.start, span.end) != (BASE + 4, BASE + 6)
        || !matches!(current.stretch_at(BASE + 4), Stretch::Absent { end } if end == BASE + 6)
        || current.read_u8(BASE + 4).is_ok()
        || snapshot.memory(OriginSet::IMAGE_STATIC).read_u8(BASE + 4)? != b'E'
        || snapshot.origin_at(BASE + 3).origin != Origin::ProducerEdit(size)
    {
        return Err("snapshot accepted the wrong origin or interval".into());
    }
    // Even adjacent edits of the same kind cannot jointly authorize a restore.
    let crossing = ModulePart::new(BASE, 16, "synthetic")
        .edit(ProducerEdit::new(4, 2, sum))
        .edit(ProducerEdit::new(2, 2, sum))
        .restore(3, PieceRef::bytes(*b"DE"), sum);
    let result = ProcessSnapshot::from_parts(
        SnapshotParts::new(ProcessArchitecture::X86, width).module(crossing),
    );
    let Err(SnapshotRefusal::RestoreOutsideEdit {
        base: BASE,
        rva: rva @ 3,
        len: len @ 2,
        ..
    }) = result
    else {
        return Err("expected RestoreOutsideEdit on the crossing".into());
    };
    println!("image={}", std::str::from_utf8(&bytes)?);
    println!("current={} restored=refused", char::from(captured));
    println!("cross_edit=refused rva={rva} len={len}");
    Ok(())
}
