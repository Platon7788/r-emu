use super::*;
use crate::diagnostics::Diagnostics;

/// `{12345678-9ABC-DEF0-1122-334455667788}` in RSDS (little-endian) order.
const GUID: [u8; 16] = [
    0x78, 0x56, 0x34, 0x12, 0xBC, 0x9A, 0xF0, 0xDE, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
];
const KEY: &str = "123456789ABCDEF011223344556677882";
const BS: usize = 512;

fn info(age: u32, filename: &str) -> PdbInfo {
    PdbInfo {
        guid: GUID,
        age,
        filename: filename.to_string(),
    }
}

/// A minimal MSF 7.00 file: superblock, directory map at block 3, directory
/// at block 4, the information stream at block 5 and, with `dbi`, a DBI
/// header at block 6 carrying `dbi` as the linker's age.
fn msf(guid: [u8; 16], information_age: u32, dbi: Option<u32>) -> Vec<u8> {
    let blocks = 7;
    let mut f = vec![0u8; blocks * BS];
    f[..32].copy_from_slice(MSF_MAGIC);
    let put = |f: &mut Vec<u8>, at: usize, v: u32| f[at..at + 4].copy_from_slice(&v.to_le_bytes());
    put(&mut f, 32, BS as u32); // block size
    put(&mut f, 36, 1); // free block map
    put(&mut f, 40, blocks as u32);
    let streams: Vec<(u32, Vec<u32>)> = vec![
        (0, vec![]),
        (28, vec![5]),
        (NIL_STREAM, vec![]),
        (
            if dbi.is_some() { 12 } else { NIL_STREAM },
            if dbi.is_some() { vec![6] } else { vec![] },
        ),
    ];
    let mut dir = Vec::new();
    dir.extend_from_slice(&(streams.len() as u32).to_le_bytes());
    for (size, _) in &streams {
        dir.extend_from_slice(&size.to_le_bytes());
    }
    for (_, list) in &streams {
        for b in list {
            dir.extend_from_slice(&b.to_le_bytes());
        }
    }
    put(&mut f, 44, dir.len() as u32);
    put(&mut f, 52, 3); // block map address
    put(&mut f, 3 * BS, 4);
    f[4 * BS..4 * BS + dir.len()].copy_from_slice(&dir);
    put(&mut f, 5 * BS, 20000404);
    put(&mut f, 5 * BS + 4, 0x5f00_0000);
    put(&mut f, 5 * BS + 8, information_age);
    f[5 * BS + 12..5 * BS + 28].copy_from_slice(&guid);
    if let Some(age) = dbi {
        put(&mut f, 6 * BS, u32::MAX);
        put(&mut f, 6 * BS + 4, 19990903);
        put(&mut f, 6 * BS + 8, age);
    }
    f
}

struct Store(PathBuf);
impl Store {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("rdex-pdb-store-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Store(dir)
    }
    fn put(&self, relative: &str, bytes: &[u8]) -> PathBuf {
        let path = self.0.join(relative);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, bytes).unwrap();
        path
    }
    fn options(&self) -> DiskImageOptions {
        DiskImageOptions::new().store(&self.0)
    }
}
impl Drop for Store {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn codes(d: &Diagnostics) -> Vec<&'static str> {
    d.iter().map(|r| r.code).collect()
}

#[test]
fn the_store_key_is_the_symbol_servers() {
    assert_eq!(pdb_store_key(&info(2, "a.pdb")), KEY);
    assert_eq!(
        pdb_store_key(&info(0x1F, "a.pdb")),
        "123456789ABCDEF011223344556677881F"
    );
}

#[test]
fn a_pdb_of_the_images_identity_is_found_flat_and_two_tier() {
    let store = Store::new("found");
    let flat = store.put(&format!("app.pdb/{KEY}/app.pdb"), &msf(GUID, 2, Some(2)));
    let options = store.options();
    let (found, diagnostics) = options
        .find_pdb_with_diagnostics(&info(2, r"C:\build\out\app.pdb"))
        .unwrap();
    assert_eq!(found.unwrap().path, flat);
    assert!(diagnostics.is_empty(), "{diagnostics:?}");

    let store = Store::new("tier");
    let tier = store.put(&format!("li/lib.pdb/{KEY}/lib.pdb"), &msf(GUID, 3, Some(2)));
    let found = store
        .options()
        .find_pdb(&info(2, "/home/b/lib.pdb"))
        .unwrap()
        .unwrap();
    assert_eq!(found.path, tier);
    assert_eq!(
        found.information_age, 3,
        "the information age may run ahead of the image's"
    );
    assert_eq!(found.linker_age, Some(2));
}

#[test]
fn another_builds_pdb_at_the_right_place_is_passed_over_by_name() {
    let store = Store::new("other");
    let mut other = GUID;
    other[15] ^= 1;
    store.put(&format!("app.pdb/{KEY}/app.pdb"), &msf(other, 2, Some(2)));
    let (found, d) = store
        .options()
        .find_pdb_with_diagnostics(&info(2, "app.pdb"))
        .unwrap();
    assert!(found.is_none());
    assert_eq!(codes(&d), [PDB_IDENTITY_MISMATCH, PDB_NOT_FOUND]);

    // The GUID agrees but the linker wrote another age into the DBI header.
    let store = Store::new("linker");
    store.put(&format!("app.pdb/{KEY}/app.pdb"), &msf(GUID, 2, Some(1)));
    let (found, d) = store
        .options()
        .find_pdb_with_diagnostics(&info(2, "app.pdb"))
        .unwrap();
    assert!(found.is_none());
    assert_eq!(codes(&d), [PDB_IDENTITY_MISMATCH, PDB_NOT_FOUND]);

    // An information age below the image's cannot belong to it.
    let store = Store::new("older");
    store.put(&format!("app.pdb/{KEY}/app.pdb"), &msf(GUID, 1, None));
    assert!(
        store
            .options()
            .find_pdb(&info(2, "app.pdb"))
            .unwrap()
            .is_none()
    );
}

#[test]
fn a_compressed_pdb_is_refused_by_name() {
    let store = Store::new("cab");
    store.put(&format!("app.pdb/{KEY}/app.pd_"), b"MSCF\0\0\0\0");
    let (found, d) = store
        .options()
        .find_pdb_with_diagnostics(&info(2, "app.pdb"))
        .unwrap();
    assert!(found.is_none());
    assert_eq!(codes(&d), [PDB_COMPRESSED, PDB_NOT_FOUND]);
}

#[test]
fn a_file_that_is_not_a_sound_pdb_is_unreadable_not_a_panic() {
    let good = msf(GUID, 2, Some(2));
    let mut cases: Vec<(&str, Vec<u8>)> = vec![
        ("empty", vec![]),
        ("not msf", b"hello".repeat(200)),
        ("truncated", good[..5 * BS].to_vec()),
    ];
    let mut bad_block = good.clone();
    bad_block[3 * BS..3 * BS + 4].copy_from_slice(&99u32.to_le_bytes());
    cases.push(("directory block outside the file", bad_block));
    let mut huge_dir = good.clone();
    huge_dir[44..48].copy_from_slice(&u32::MAX.to_le_bytes());
    cases.push(("directory past one map block", huge_dir));
    let mut block_zero = good.clone();
    let list_at = 4 * BS + 4 + 16;
    block_zero[list_at..list_at + 4].copy_from_slice(&0u32.to_le_bytes());
    cases.push(("stream on the superblock", block_zero));
    let mut many = good.clone();
    many[4 * BS..4 * BS + 4].copy_from_slice(&u32::MAX.to_le_bytes());
    cases.push(("stream count", many));
    let mut odd = good;
    odd[32..36].copy_from_slice(&700u32.to_le_bytes());
    cases.push(("block size", odd));
    for (label, bytes) in cases {
        let store = Store::new("bad");
        store.put(&format!("app.pdb/{KEY}/app.pdb"), &bytes);
        let (found, d) = store
            .options()
            .find_pdb_with_diagnostics(&info(2, "app.pdb"))
            .unwrap();
        assert!(found.is_none(), "{label}");
        assert_eq!(codes(&d), [PDB_UNREADABLE, PDB_NOT_FOUND], "{label}: {d:?}");
    }
}

#[test]
fn nothing_is_searched_without_a_store_and_a_bad_name_is_an_error() {
    let (found, d) = DiskImageOptions::new()
        .find_pdb_with_diagnostics(&info(2, "app.pdb"))
        .unwrap();
    assert!(found.is_none());
    assert_eq!(codes(&d), [PDB_NOT_FOUND]);
    assert!(d.iter().next().unwrap().message.contains("none was given"));
    for name in ["", r"C:\build\", "..", "c:x.pdb"] {
        assert!(
            DiskImageOptions::new().find_pdb(&info(2, name)).is_err(),
            "{name:?}"
        );
    }
}

#[test]
fn a_symbol_path_contributes_only_its_local_directories() {
    let store = Store::new("ntpath");
    store.put(&format!("app.pdb/{KEY}/app.pdb"), &msf(GUID, 2, Some(2)));
    let value = format!(
        r"srv*{}*https://msdl.microsoft.com/download/symbols;\\server\share",
        store.0.display()
    );
    let options = DiskImageOptions::new().nt_symbol_path(true);
    let plan = SearchPlan::resolve(&options, Some(&value));
    assert_eq!(plan.stores, std::slice::from_ref(&store.0));
    let (found, _) = search(
        &info(2, "app.pdb"),
        "app.pdb",
        Vec::new(),
        &plan.stores,
        &plan.skipped,
        Diagnostics::new(),
    );
    assert!(found.is_some());
}

#[test]
fn the_recorded_pdb_path_is_looked_at_first_when_asked_and_only_then() {
    let build = Store::new("recorded");
    let at = build.put("out/app.pdb", &msf(GUID, 2, Some(2)));
    let recorded = info(2, &at.display().to_string());

    // Off by default: the recorded path is the build machine's.
    assert!(
        DiskImageOptions::new()
            .find_pdb(&recorded)
            .unwrap()
            .is_none()
    );

    let found = DiskImageOptions::new()
        .recorded_path(true)
        .find_pdb(&recorded)
        .unwrap()
        .expect("the PDB sits where the linker recorded it");
    assert_eq!(found.path, at);

    // Another build's file there is passed over by name, and the store is
    // still searched after it.
    let store = Store::new("recorded-store");
    let good = store.put(&format!("app.pdb/{KEY}/app.pdb"), &msf(GUID, 2, Some(2)));
    let stale = build.put("stale/app.pdb", &msf([9; 16], 2, Some(2)));
    let (found, diagnostics) = store
        .options()
        .recorded_path(true)
        .find_pdb_with_diagnostics(&info(2, &stale.display().to_string()))
        .unwrap();
    assert_eq!(found.unwrap().path, good);
    assert_eq!(codes(&diagnostics), [PDB_IDENTITY_MISMATCH]);
}

#[test]
fn a_recorded_pdb_path_on_a_share_is_refused_without_opening_it() {
    let (found, diagnostics) = DiskImageOptions::new()
        .recorded_path(true)
        .find_pdb_with_diagnostics(&info(2, r"\\build-server\drop\app.pdb"))
        .unwrap();
    assert!(found.is_none());
    assert!(
        codes(&diagnostics).contains(&RECORDED_PATH_REFUSED),
        "{diagnostics:?}"
    );
}

#[test]
fn a_bare_recorded_name_is_no_recorded_path_and_draws_no_note() {
    // rustc records only the file name (`/PDBALTPATH:%_PDB%`). That is not a
    // path to refuse: there is none, and the store answers.
    let store = Store::new("bare");
    let good = store.put(&format!("app.pdb/{KEY}/app.pdb"), &msf(GUID, 2, Some(2)));
    let (found, diagnostics) = store
        .options()
        .recorded_path(true)
        .find_pdb_with_diagnostics(&info(2, "app.pdb"))
        .unwrap();
    assert_eq!(found.unwrap().path, good);
    assert!(diagnostics.is_empty(), "{diagnostics:?}");
}

#[test]
fn a_directory_at_the_place_is_no_file_not_an_unreadable_pdb() {
    let store = Store::new("dir");
    std::fs::create_dir_all(store.0.join(format!("app.pdb/{KEY}/app.pdb"))).unwrap();
    let (found, diagnostics) = store
        .options()
        .find_pdb_with_diagnostics(&info(2, "app.pdb"))
        .unwrap();
    assert!(found.is_none());
    assert_eq!(codes(&diagnostics), [PDB_NOT_FOUND]);
}
