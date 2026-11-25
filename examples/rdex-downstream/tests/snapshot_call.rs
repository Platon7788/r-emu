use rdex::{
    Abi, FunctionExecutor, ProcessArchitecture, ProcessTrait, ReturnKind,
    facts::Permission,
    origin::{OriginSet, ProducerEdit, ProducerEditKind},
    piece_memory::{AddressWidth, Piece, PieceMemory},
    process_snapshot::{
        ModulePart, PieceRef, ProcessSnapshot, ProcessWorlds, SnapshotParts, ThreadPart,
    },
    teb_worlds::TebWidth::{Bits32, Bits64},
};
use std::{fs, io::Write};
const X: u64 = 0x410000;
const W: u64 = 0x1_0041_0000;
const T: u64 = 0x30000;
const H: u64 = 0x1_0003_0000;

#[test]
fn fresh_calls_keep_thread_world_and_origin_policy_together() {
    let path = std::env::temp_dir().join(format!("rdex-authored-call-{}.bin", std::process::id()));
    struct Cleanup(std::path::PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = fs::remove_file(&self.0);
        }
    }
    let mut f = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&path)
        .unwrap();
    let _cleanup = Cleanup(path.clone());
    let mut b = vec![0; 0x5000];
    // The Win32 function adds a static u32 to the selected thread's u32 marker.
    b[..6].copy_from_slice(&[0x64, 0xa1, 0x24, 0, 0, 0]);
    b[6..8].copy_from_slice(&[0x03, 0x05]);
    b[8..12].copy_from_slice(&((X + 0x40) as u32).to_le_bytes());
    b[12] = 0xc3;
    // The Win64 function returns the selected GS thread marker plus seven.
    b[0x1000..0x100c]
        .copy_from_slice(&[0x65, 0x8b, 0x04, 0x25, 0x48, 0, 0, 0, 0x83, 0xc0, 7, 0xc3]);
    for (i, tid) in [(0usize, 13u32), (1, 35)] {
        let at = 0x2000 + i * 0x1000;
        b[at + 0x18..at + 0x1c].copy_from_slice(&((T as u32) + i as u32 * 0x1000).to_le_bytes());
        b[at + 0x24..at + 0x28].copy_from_slice(&tid.to_le_bytes());
    }
    b[0x4030..0x4038].copy_from_slice(&H.to_le_bytes());
    b[0x4048..0x404c].copy_from_slice(&35u32.to_le_bytes());
    f.write_all(&b).unwrap();
    drop(f);
    let rx = Permission::READ | Permission::EXEC;
    let mem = PieceMemory::map(
        vec![
            Piece::new(X, 0x1000, &path, 0, rx),
            Piece::new(W, 0x1000, &path, 0x1000, rx),
            Piece::new(T, 0x2000, &path, 0x2000, Permission::READ),
            Piece::new(H, 0x1000, &path, 0x4000, Permission::READ),
        ],
        AddressWidth::Bits64,
    )
    .unwrap();
    let kind = ProducerEditKind::Checksum;
    let s = ProcessSnapshot::from_parts(
        SnapshotParts::new(ProcessArchitecture::X86, AddressWidth::Bits64)
            .worlds(ProcessWorlds::Wow64Both)
            .memory(mem)
            .module(
                ModulePart::new(X, 0x1000, "same.dll")
                    .recorded_path(r"C:\x86\same.dll")
                    .world(Bits32)
                    .edit(ProducerEdit::new(0x40, 4, kind))
                    .restore(0x40, PieceRef::bytes(7u32.to_le_bytes()), kind),
            )
            .module(ModulePart::new(W, 0x1000, "same.dll").world(Bits64))
            .module(
                ModulePart::new(X + 0x2000, 0x100, "dupe.dll")
                    .world(Bits32)
                    .recorded_path(r"C:\first\dupe.dll")
                    .appendix(0x100, PieceRef::bytes(*b"D1")),
            )
            .module(
                ModulePart::new(X + 0x3000, 0x100, "dupe.dll")
                    .world(Bits32)
                    .recorded_path(r"C:\second\dupe.dll"),
            )
            .module(ModulePart::new(X + 0x4000, 0x100, "unclassified.dll"))
            .thread(ThreadPart::new(13).teb(T))
            .thread(ThreadPart::new(35).teb(T + 0x1000).teb64(H)),
    )
    .unwrap();
    for (id, w, orig, base, want) in [
        (13, Bits32, OriginSet::IMAGE_STATIC, X, Some(20)),
        (35, Bits32, OriginSet::IMAGE_STATIC, X, Some(42)),
        (35, Bits32, OriginSet::CURRENT, X, None),
        (35, Bits64, OriginSet::CURRENT, W, Some(42)),
    ] {
        let src = s.call_source(id, w, orig).unwrap();
        assert_eq!(src.teb_proof().unwrap().unwrap().thread_id, id);
        assert!(src.get_thread_context().unwrap().is_none());
        assert_eq!(src.get_module_base_address("SAME.DLL"), Some(base));
        assert_eq!(src.list_modules().len(), if w == Bits32 { 3 } else { 1 });
        assert!(src.get_module_base_address("unclassified.dll").is_none());
        assert!(src.get_module_base_address("dupe.dll").is_none());
        assert_eq!(
            src.get_module_base_address(r"C:\second\dupe.dll"),
            (w == Bits32).then_some(X + 0x3000)
        );
        assert_eq!(
            src.import_directory_appendix(X + 0x2000),
            (w == Bits32).then_some((0x100, &b"D1"[..]))
        );
        if w == Bits32 {
            assert_eq!(
                src.create_memory().unwrap().read_u32(X + 0x40).ok(),
                want.map(|_| 7)
            );
            assert_eq!(src.get_module_base_address(r"C:\x86\same.dll"), Some(X));
            assert!(src.get_module_base_address(r"C:\other\same.dll").is_none());
        }
        assert_eq!(src.find_module_for_address(base + 3).unwrap().offset, 3);
        assert!(
            src.find_module_for_address(if base == X { W } else { X })
                .is_none()
        );
        assert_eq!(
            src.captured_ranges().iter().any(|&(_, e)| e > 1u64 << 32),
            w == Bits64
        );
        let mut exec = FunctionExecutor::new(&src).unwrap();
        assert!(!exec.is_zero_fill_enabled());
        assert_eq!(exec.protections_are_synthetic(), orig != OriginSet::CURRENT);
        let actual = if w == Bits32 {
            exec.execute_win32_function(base, Abi::Cdecl32, vec![], ReturnKind::InRegister)
                .map(|out| u64::from(out.eax))
        } else {
            exec.execute_function(base, vec![])
                .map(|()| exec.get_return_value())
        };
        match want {
            Some(value) => assert_eq!(actual.unwrap(), value),
            None => assert!(
                actual.is_err(),
                "captured-only call used restored arithmetic data"
            ),
        }
    }
    assert!(s.call_source(13, Bits64, OriginSet::CURRENT).is_err());
}
