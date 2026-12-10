//! `DiskImageOptions::find_pdb` against a PDB a real linker wrote.
//!
//! The unit tests in `src/pdb_store/tests.rs` hold the search and the MSF
//! reader to hand-built files. Here the reader meets what `link.exe` actually
//! wrote. rustc builds a small program with full debug information, and its
//! own `RSDS` record (read with rdex's debug-directory reader) is the
//! identity searched for:
//! - at the path the linker recorded, which is the output directory here;
//! - in a symbol store laid out as `<name>/<KEY>/<name>`.
//!
//! It needs the MSVC linker that the workspace itself builds with on Windows.

#![cfg(all(windows, target_arch = "x86_64"))]

use rdex::DiskImageOptions;
use rdex::PeImage;
use rdex::pe_debug::{DebugPayload, PdbInfo, read_pe_debug_directory};
use std::path::PathBuf;
use std::process::Command;

fn scratch() -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join("pdb-store-test")
        .join(format!("run-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Build a small program with `-C debuginfo=2` into `dir` and return the
/// executable's own RSDS record. rustc asks the linker to record only the
/// PDB's file name (`/PDBALTPATH:%_PDB%`); the full path is asked for here
/// instead, which is what a C or C++ build records by default.
fn build(dir: &std::path::Path) -> PdbInfo {
    let source = dir.join("pdbwitness.rs");
    std::fs::write(&source, "fn main() { println!(\"pdb witness\"); }\n").unwrap();
    let exe = dir.join("pdbwitness.exe");
    let output = Command::new("rustc")
        .args(["--edition", "2024", "-C", "debuginfo=2"])
        .arg("-C")
        .arg(format!(
            "link-arg=/PDBALTPATH:{}",
            dir.join("pdbwitness.pdb").display()
        ))
        .arg(&source)
        .arg("-o")
        .arg(&exe)
        .output()
        .expect("rustc runs");
    assert!(
        output.status.success(),
        "rustc could not build the witness: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let file = std::fs::read(&exe).unwrap();
    let image = PeImage::load(&file).unwrap();
    read_pe_debug_directory(&image)
        .unwrap()
        .into_iter()
        .find_map(|entry| match entry.payload {
            DebugPayload::CodeView(info) => Some(info),
            _ => None,
        })
        .expect("a /DEBUG link writes an RSDS record")
}

#[test]
fn a_linker_written_pdb_is_found_at_its_recorded_path_and_in_a_store() {
    let dir = scratch();
    let pdb = build(&dir);
    let recorded = PathBuf::from(&pdb.filename);
    assert!(recorded.is_file(), "the linker wrote {recorded:?}");

    let found = DiskImageOptions::new()
        .recorded_path(true)
        .find_pdb(&pdb)
        .unwrap()
        .expect("the PDB the linker wrote is the image's own");
    assert_eq!(found.path, recorded);
    assert!(found.information_age >= pdb.age);
    assert_eq!(
        found.linker_age,
        Some(pdb.age),
        "the DBI stream carries the image's age"
    );

    // The same file in a symbol store, with the recorded path turned off.
    let store = dir.join("store");
    let name = recorded.file_name().unwrap().to_str().unwrap().to_string();
    let guid = &pdb.guid;
    let key = format!(
        "{:08X}{:04X}{:04X}{}{:X}",
        u32::from_le_bytes(guid[0..4].try_into().unwrap()),
        u16::from_le_bytes(guid[4..6].try_into().unwrap()),
        u16::from_le_bytes(guid[6..8].try_into().unwrap()),
        guid[8..]
            .iter()
            .map(|byte| format!("{byte:02X}"))
            .collect::<String>(),
        pdb.age
    );
    let placed = store.join(&name).join(&key).join(&name);
    std::fs::create_dir_all(placed.parent().unwrap()).unwrap();
    std::fs::copy(&recorded, &placed).unwrap();
    let found = DiskImageOptions::new()
        .store(&store)
        .find_pdb(&pdb)
        .unwrap()
        .expect("the store holds the image's PDB under its key");
    assert_eq!(found.path, placed);

    // A byte of the GUID changed: the file is now another build's.
    let mut other = pdb.clone();
    other.guid[0] ^= 1;
    assert!(
        DiskImageOptions::new()
            .recorded_path(true)
            .find_pdb(&other)
            .unwrap()
            .is_none(),
        "a PDB whose GUID is not the image's must never be returned"
    );
}
