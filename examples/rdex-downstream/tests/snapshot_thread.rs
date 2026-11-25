use rdex::{
    ProcessArchitecture::{Arm64, X64, X86},
    facts::{MemoryTrait, Permission},
    origin::{OriginSet, ProducerEdit, ProducerEditKind},
    piece_memory::{AddressWidth, Piece, PieceMemory},
    process_snapshot::{
        ModulePart, PieceRef, ProcessSnapshot, ProcessWorlds, SnapshotParts, ThreadPart,
    },
    teb_worlds::{
        TebProof,
        TebWidth::{Bits32, Bits64},
    },
};
use std::{fs, io::Write};
const LO: u64 = 0x10000;
const HI: u64 = 0x1_0001_0000;

#[test]
fn selects_only_the_named_thread_world_and_origin_policy() {
    let file = std::env::temp_dir().join(format!("rdex-thread-view-{}.bin", std::process::id()));
    struct Cleanup(std::path::PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = fs::remove_file(&self.0);
        }
    }
    let mut f = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&file)
        .unwrap();
    let _cleanup = Cleanup(file.clone());
    let mut bytes = [0u8; 0x300];
    bytes[0x18..0x1c].copy_from_slice(&(LO as u32).to_le_bytes());
    bytes[0x118..0x11c].copy_from_slice(&((LO + 0x100) as u32).to_le_bytes());
    bytes[0x230..0x238].copy_from_slice(&HI.to_le_bytes());
    f.write_all(&bytes).unwrap();
    drop(f);
    let mem = || {
        PieceMemory::map(
            vec![
                Piece::new(LO, 0x200, &file, 0, Permission::READ),
                Piece::new(HI, 0x100, &file, 0x200, Permission::READ),
            ],
            AddressWidth::Bits64,
        )
        .unwrap()
    };
    let kind = ProducerEditKind::Checksum;
    let make = |edited: u32| {
        ProcessSnapshot::from_parts(
            SnapshotParts::new(X86, AddressWidth::Bits64)
                .worlds(ProcessWorlds::Wow64Both)
                .memory(mem())
                .module(
                    ModulePart::new(LO, 0x200, "fixture")
                        .edit(ProducerEdit::new(edited, 4, kind))
                        .restore(
                            edited,
                            PieceRef::bytes(if edited == 0x18 {
                                (LO as u32).to_le_bytes()
                            } else {
                                42u32.to_le_bytes()
                            }),
                            kind,
                        ),
                )
                .thread(ThreadPart::new(7).teb(LO).teb64(HI))
                .thread(ThreadPart::new(8).teb(LO + 0x100))
                .thread(ThreadPart::new(9).teb(0)),
        )
        .unwrap()
    };
    let s = make(0x48);
    let (a, cur) = s.thread_memory(7, Bits32, OriginSet::CURRENT).unwrap();
    assert_eq!(
        (a.thread_id, a.width, a.address, a.proof),
        (7, Bits32, LO, TebProof::Listed)
    );
    assert!(cur.read_u32(LO + 0x48).is_err());
    assert!(cur.read_u64(HI + 0x30).is_err());
    let (b, img) = s.thread_memory(8, Bits32, OriginSet::IMAGE_STATIC).unwrap();
    assert_eq!(b.address, LO + 0x100);
    assert_eq!(img.read_u32(LO + 0x48).unwrap(), 42);
    let (c, wide) = s.thread_memory(7, Bits64, OriginSet::CURRENT).unwrap();
    assert_eq!(c.address, HI);
    assert_eq!(wide.read_u64(HI + 0x30).unwrap(), HI);
    assert!(s.thread_memory(8, Bits64, OriginSet::CURRENT).is_err());
    assert!(s.thread_memory(123, Bits32, OriginSet::CURRENT).is_err());
    assert!(s.thread_memory(9, Bits32, OriginSet::CURRENT).is_err());
    let altered = make(0x18);
    assert_eq!(
        altered
            .memory(OriginSet::IMAGE_STATIC)
            .read_u32(LO + 0x18)
            .unwrap(),
        LO as u32
    );
    assert!(
        altered
            .thread_memory(7, Bits32, OriginSet::IMAGE_STATIC)
            .is_err()
    );
}
#[test]
fn absent_and_non_x86_worlds_do_not_return_a_view() {
    for arch in [X64, Arm64] {
        let s = ProcessSnapshot::from_parts(
            SnapshotParts::new(arch, AddressWidth::Bits64).thread(ThreadPart::new(7).teb(0x10000)),
        )
        .unwrap();
        assert!(s.thread_memory(7, Bits32, OriginSet::IMAGE).is_err());
        assert!(s.thread_memory(7, Bits64, OriginSet::IMAGE).is_err());
    }
}
