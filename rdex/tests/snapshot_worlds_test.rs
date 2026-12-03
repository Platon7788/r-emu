//! Task ARCH-AUDIT-2a2, step 0b (the owner's O6): both worlds of a WoW64
//! process in one snapshot.
//!
//! * (a) `from_parts`' width check: parts that do not say `.worlds` meet
//!   task 2a1's check exactly; `Wow64Both` accepts `X86` + `Bits64`;
//!   `Wow64GuestOnly` refuses `Bits64` with `WorldsDisagree`;
//! * (b) a `Wow64Both` fixture: a 32-bit module below 4 GiB, a 64-bit one
//!   above it, a 64-bit one below it and the PEB64 below it. `modules_in`
//!   splits by world, not by address; `memory_in(Bits32, ..)` reads the
//!   PEB64 and refuses the 64-bit module above 4 GiB (`Absent` to
//!   `u64::MAX`); `memory_in(Bits64, ..)` is `memory(..)`;
//! * (e) `module.world`: from the captured header's `Machine`, `None` when
//!   the header is not captured, the producer's statement when it gives one;
//! * (d, native) a native x64 minidump's snapshot is `Native` and its
//!   modules' world is read from their captured headers.
//!
//! Synthetic and host-independent.

#[path = "pe_fixture/mod.rs"]
mod pe_fixture;
#[path = "shared_tmp/run_directory.rs"]
mod run_directory;
#[path = "shared_tmp/mod.rs"]
#[allow(dead_code)]
mod shared_tmp;
#[path = "synth_dump/mod.rs"]
mod synth_dump;

use std::path::{Path, PathBuf};

use rdex::ProcessArchitecture;
use rdex::origin::OriginSet;
use rdex::piece_memory::{AddressWidth, Piece, PieceMemory};
use rdex::process_snapshot::{
    ModulePart, ProcessSnapshot, ProcessWorlds, SnapshotParts, SnapshotRefusal,
};
use rdex::teb_worlds::TebWidth;
use remu64::Permission;
use remu64::memory::{MemoryTrait, Stretch};

use pe_fixture::{Fixture, Section};

/// The 32-bit module (the guest's main image).
const GUEST: u64 = 0x1040_0000;
/// The 64-bit module below 4 GiB (`wow64cpu.dll`).
const LOW64: u64 = 0x7700_0000;
/// The 64-bit module above 4 GiB (`ntdll.dll` of the 64-bit world).
const HIGH64: u64 = 0x7ff8_0000_0000;
/// The PEB64, below 4 GiB.
const PEB64: u64 = 0x3d_f000;
const SIZE: u64 = 0x5000;

fn run_dir(tag: &str) -> PathBuf {
    let dir = crate::run_directory::process_directory("snapshot-worlds-").join(tag);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// One header page of a fixture of `width` at `base`, written to `dir`.
fn header_page(dir: &Path, name: &str, width: TebWidth, base: u64) -> PathBuf {
    let fixture = match width {
        TebWidth::Bits32 => Fixture::x86(),
        TebWidth::Bits64 => Fixture::x64(),
    };
    let file = fixture
        .image_base(base)
        .size_of_image(SIZE as u32)
        .section(Section::text(vec![0xC3; 0x200]))
        .build();
    let mut page = file[..0x400].to_vec();
    page.resize(0x1000, 0);
    let path = dir.join(name);
    std::fs::write(&path, &page).unwrap();
    path
}

/// The two-world fixture's parts, before `.worlds`.
fn two_world_parts(dir: &Path) -> SnapshotParts {
    let guest = header_page(dir, "guest.bin", TebWidth::Bits32, GUEST);
    let low = header_page(dir, "low64.bin", TebWidth::Bits64, LOW64);
    let high = header_page(dir, "high64.bin", TebWidth::Bits64, HIGH64);
    let peb64 = dir.join("peb64.bin");
    std::fs::write(&peb64, vec![0x64u8; 0x1000]).unwrap();
    let memory = PieceMemory::map(
        vec![
            Piece::new(GUEST, 0x1000, &guest, 0, Permission::READ),
            Piece::new(LOW64, 0x1000, &low, 0, Permission::READ),
            Piece::new(HIGH64, 0x1000, &high, 0, Permission::READ),
            Piece::new(
                PEB64,
                0x1000,
                &peb64,
                0,
                Permission::READ | Permission::WRITE,
            ),
        ],
        AddressWidth::Bits64,
    )
    .expect("the pieces map");
    SnapshotParts::new(ProcessArchitecture::X86, AddressWidth::Bits64)
        .memory(memory)
        .module(ModulePart::new(GUEST, SIZE, "target-a.bin"))
        .module(ModulePart::new(LOW64, SIZE, "wow64cpu.dll"))
        .module(ModulePart::new(HIGH64, SIZE, "ntdll.dll"))
}

fn outcome(parts: SnapshotParts) -> String {
    match ProcessSnapshot::from_parts(parts) {
        Ok(snapshot) => format!("accepted {:?}", snapshot.worlds()),
        Err(SnapshotRefusal::ArchitectureAndWidthDisagree { .. }) => {
            "ArchitectureAndWidthDisagree".to_string()
        }
        Err(SnapshotRefusal::WorldsDisagree { worlds, .. }) => {
            format!("WorldsDisagree {worlds:?}")
        }
        Err(other) => format!("refused otherwise: {other}"),
    }
}

/// (a): the width check, with and without `.worlds`.
#[test]
fn a_the_width_check_is_task_2a1s_unless_the_parts_say_their_worlds() {
    let bare = |architecture, width| SnapshotParts::new(architecture, width);
    let mut wrong = Vec::new();
    let mut check = |name: &str, parts: SnapshotParts, want: &str| {
        let got = outcome(parts);
        if got != want {
            wrong.push(format!("{name}: {got}, want {want}"));
        }
    };
    use ProcessArchitecture::{X64, X86};
    use ProcessWorlds::{Native, Wow64Both, Wow64GuestOnly};
    check(
        "X86 Bits64, no worlds",
        bare(X86, AddressWidth::Bits64),
        "ArchitectureAndWidthDisagree",
    );
    check(
        "X64 Bits32, no worlds",
        bare(X64, AddressWidth::Bits32),
        "ArchitectureAndWidthDisagree",
    );
    check(
        "X86 Bits32, no worlds",
        bare(X86, AddressWidth::Bits32),
        "accepted Native",
    );
    check(
        "X86 Bits64, Native",
        bare(X86, AddressWidth::Bits64).worlds(Native),
        "ArchitectureAndWidthDisagree",
    );
    check(
        "X86 Bits64, Wow64Both",
        bare(X86, AddressWidth::Bits64).worlds(Wow64Both),
        "accepted Wow64Both",
    );
    check(
        "X64 Bits64, Wow64Both",
        bare(X64, AddressWidth::Bits64).worlds(Wow64Both),
        "accepted Wow64Both",
    );
    check(
        "X86 Bits32, Wow64Both",
        bare(X86, AddressWidth::Bits32).worlds(Wow64Both),
        "WorldsDisagree Wow64Both",
    );
    check(
        "X86 Bits64, Wow64GuestOnly",
        bare(X86, AddressWidth::Bits64).worlds(Wow64GuestOnly),
        "WorldsDisagree Wow64GuestOnly",
    );
    check(
        "X64 Bits64, Wow64GuestOnly",
        bare(X64, AddressWidth::Bits64).worlds(Wow64GuestOnly),
        "WorldsDisagree Wow64GuestOnly",
    );
    check(
        "X86 Bits32, Wow64GuestOnly",
        bare(X86, AddressWidth::Bits32).worlds(Wow64GuestOnly),
        "accepted Wow64GuestOnly",
    );
    check(
        "Arm64 Bits64, Wow64Both",
        bare(ProcessArchitecture::Arm64, AddressWidth::Bits64).worlds(Wow64Both),
        "WorldsDisagree Wow64Both",
    );
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// (b): the two worlds of one address space.
#[test]
fn b_a_two_world_snapshot_splits_its_modules_and_memory_by_world_not_by_address() {
    let dir = run_dir("b");
    let snapshot =
        ProcessSnapshot::from_parts(two_world_parts(&dir).worlds(ProcessWorlds::Wow64Both))
            .expect("a two-world snapshot");
    assert_eq!(snapshot.worlds(), ProcessWorlds::Wow64Both);
    assert_eq!(snapshot.address_width(), AddressWidth::Bits64);
    assert_eq!(snapshot.architecture(), ProcessArchitecture::X86);
    let bases = |world| -> Vec<u64> { snapshot.modules_in(world).map(|m| m.base).collect() };
    assert_eq!(bases(TebWidth::Bits32), vec![GUEST], "the 32-bit world");
    assert_eq!(
        bases(TebWidth::Bits64),
        vec![LOW64, HIGH64],
        "the 64-bit world, wow64cpu below 4 GiB included"
    );
    for set in [OriginSet::CURRENT, OriginSet::IMAGE] {
        let guest = snapshot.memory_in(TebWidth::Bits32, set);
        let mut word = [0u8; 4];
        guest
            .read(PEB64, &mut word)
            .expect("the 32-bit world reads the PEB64 below 4 GiB");
        assert_eq!(word, [0x64; 4]);
        guest.read(GUEST, &mut word).expect("and its own module");
        assert!(
            guest.read(HIGH64, &mut word).is_err(),
            "the 32-bit world cannot address the 64-bit module above 4 GiB"
        );
        assert!(guest.permissions(HIGH64).is_err());
        assert!(guest.find_region(HIGH64).is_none());
        assert_eq!(
            guest.stretch_at(HIGH64),
            Stretch::Absent { end: u64::MAX },
            "Absent to the end of the address space"
        );
        assert_eq!(guest.stretch_at(1 << 32), Stretch::Absent { end: u64::MAX });
        // Below 4 GiB the stretch never runs past it.
        match guest.stretch_at(0xffff_f000) {
            Stretch::Absent { end } | Stretch::Held { end } | Stretch::Zero { end } => {
                assert!(end <= 1 << 32, "a 32-bit stretch ends at {end:#x}")
            }
            other => panic!("{other:?}"),
        }
        let host = snapshot.memory_in(TebWidth::Bits64, set);
        let whole = snapshot.memory(set);
        for addr in [PEB64, GUEST, LOW64, HIGH64, HIGH64 + 0x1000, 1 << 32] {
            let (mut a, mut b) = ([0u8; 16], [0u8; 16]);
            assert_eq!(
                host.read(addr, &mut a).is_ok(),
                whole.read(addr, &mut b).is_ok(),
                "{addr:#x}"
            );
            assert_eq!(a, b, "{addr:#x}");
            assert_eq!(host.stretch_at(addr), whole.stretch_at(addr), "{addr:#x}");
        }
        let mut word = [0u8; 2];
        host.read(HIGH64, &mut word)
            .expect("the 64-bit world reads its module above 4 GiB");
        assert_eq!(&word, b"MZ");
    }
}

/// (e): the world of a module.
#[test]
fn e_a_modules_world_is_its_captured_headers_or_the_producers_or_none() {
    let dir = run_dir("e");
    let parts = two_world_parts(&dir)
        .module(ModulePart::new(0x2000_0000, SIZE, "uncaptured.dll"))
        .module(ModulePart::new(0x3000_0000, SIZE, "declared.dll").world(TebWidth::Bits64))
        .worlds(ProcessWorlds::Wow64Both);
    let snapshot = ProcessSnapshot::from_parts(parts).expect("the parts");
    let world = |base| snapshot.module_at(base).unwrap().world;
    assert_eq!(world(GUEST), Some(TebWidth::Bits32), "an i386 header");
    assert_eq!(world(LOW64), Some(TebWidth::Bits64), "an AMD64 header");
    assert_eq!(world(HIGH64), Some(TebWidth::Bits64), "an AMD64 header");
    assert_eq!(
        world(0x2000_0000),
        None,
        "no header captured, none declared"
    );
    assert_eq!(
        world(0x3000_0000),
        Some(TebWidth::Bits64),
        "the producer's statement"
    );
}

/// (d, native): `of_minidump` of a native x64 dump is `Native`, and a
/// module's world is its captured header's.
#[test]
fn d_a_native_minidump_is_native_and_its_modules_worlds_are_their_headers() {
    let dir = run_dir("d");
    let header = std::fs::read(header_page(&dir, "m.bin", TebWidth::Bits64, HIGH64)).unwrap();
    let mut dump = synth_dump::Dump::default();
    dump.modules.push(synth_dump::Module {
        path: r"C:\nowhere\m.dll".to_string(),
        base: HIGH64,
        size_of_image: SIZE as u32,
        time_date_stamp: 0,
        rsds: None,
    });
    dump.modules.push(synth_dump::Module {
        path: r"C:\nowhere\n.dll".to_string(),
        base: HIGH64 + 0x10_0000,
        size_of_image: SIZE as u32,
        time_date_stamp: 0,
        rsds: None,
    });
    dump.memory.push((HIGH64, header));
    let path = dump.write(&dir, "native.dmp");
    let loader = rdex::MinidumpLoader::load(&path).expect("the dump loads");
    let snapshot = loader
        .snapshot(&rdex::DiskImageOptions::searching().nt_symbol_path(false))
        .expect("of_minidump");
    assert_eq!(snapshot.worlds(), ProcessWorlds::Native);
    assert_eq!(snapshot.address_width(), AddressWidth::Bits64);
    assert_eq!(
        snapshot.module_at(HIGH64).unwrap().world,
        Some(TebWidth::Bits64)
    );
    assert_eq!(snapshot.module_at(HIGH64 + 0x10_0000).unwrap().world, None);
    assert_eq!(
        snapshot
            .memory_in(TebWidth::Bits32, OriginSet::IMAGE)
            .stretch_at(0),
        Stretch::Absent { end: u64::MAX },
        "a one-world snapshot's other world refuses everything"
    );
}

/// (c): only for a two-world snapshot, each module is searched where its
/// world's loader found it: both are recorded under `System32`, the 32-bit
/// `ntdll.dll` is found under `SysWOW64` (the redirector), the 64-bit one
/// under `System32`. The fake roots hold the same file in both directories,
/// so a search that redirected the 64-bit module would find it under
/// `SysWOW64` (today's rule for an `X86` snapshot) and say so.
#[cfg(windows)]
#[test]
fn c_a_two_world_snapshot_searches_each_module_where_its_worlds_loader_found_it() {
    use rdex::DiskImageOutcome;
    let dir = run_dir("c");
    let place = |root: &str, source: &str| -> (String, u32, u32) {
        let bytes = std::fs::read(source).unwrap_or_else(|e| panic!("{source}: {e}"));
        let image = rdex::PeImage::load(&bytes).expect("a host ntdll");
        for sub in ["System32", "SysWOW64"] {
            let at = dir.join(root).join("Windows").join(sub);
            std::fs::create_dir_all(&at).unwrap();
            std::fs::write(at.join("ntdll.dll"), &bytes).unwrap();
        }
        let recorded = dir
            .join(root)
            .join(r"Windows\System32\ntdll.dll")
            .to_string_lossy()
            .replace('/', "\\");
        (
            recorded,
            image.time_date_stamp(),
            image.size_of_image() as u32,
        )
    };
    let (guest_path, guest_tds, guest_size) = place("r32", r"C:\Windows\SysWOW64\ntdll.dll");
    let (host_path, host_tds, host_size) = place("r64", r"C:\Windows\System32\ntdll.dll");
    let parts = SnapshotParts::new(ProcessArchitecture::X86, AddressWidth::Bits64)
        .worlds(ProcessWorlds::Wow64Both)
        .files(rdex::DiskImageOptions::searching().nt_symbol_path(false))
        .module(
            ModulePart::new(0x77b0_0000, u64::from(guest_size), "ntdll.dll")
                .recorded_path(guest_path.clone())
                .identity(guest_tds, Some(guest_size), None)
                .world(TebWidth::Bits32),
        )
        .module(
            ModulePart::new(HIGH64, u64::from(host_size), "ntdll.dll")
                .recorded_path(host_path.clone())
                .identity(host_tds, Some(host_size), None)
                .world(TebWidth::Bits64),
        );
    let snapshot = ProcessSnapshot::from_parts(parts).expect("the parts");
    snapshot
        .resolve_files(&rdex::cancel::ReadOptions::new())
        .unwrap();
    let found = |base: u64| -> String {
        match snapshot.module_at(base).unwrap().file_outcome_if_searched() {
            DiskImageOutcome::Found { path, .. } => path
                .to_string_lossy()
                .replace('/', "\\")
                .to_ascii_lowercase(),
            other => format!("not found: {other:?}"),
        }
    };
    assert_eq!(
        found(0x77b0_0000),
        guest_path
            .to_ascii_lowercase()
            .replace(r"\system32\", r"\syswow64\"),
        "the 32-bit ntdll is searched where the redirector sent its loader"
    );
    assert_eq!(
        found(HIGH64),
        host_path.to_ascii_lowercase(),
        "the 64-bit ntdll is searched in System32, where the 64-bit loader found it"
    );
}
