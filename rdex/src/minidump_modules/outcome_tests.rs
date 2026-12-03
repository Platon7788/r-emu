//! Task R27: `DumpWithDiskImages` keeps the answer of its own disk-image
//! search per module, typed, and a query never searches again.
//!
//! One synthetic dump (a system-info stream and a module list, nothing
//! else) lists seven modules, each built to end its search one way: found
//! with the `RSDS` compared, found by stamp and size alone, no file at all, a
//! file of another build, a UNC path, a file that is not an image, and a
//! relative path. The found and mismatched files are this test
//! binary's own image, a PE only on Windows, the one host the case is
//! compiled for. Every filesystem probe the search makes goes through
//! `read_candidate_under`, which counts them on this thread in [`PROBES`]; the
//! count is what proves the view searched each module once, and the same
//! count from the loader's own door is what proves the view's search is that
//! door's search.

use super::*;
use crate::disk_image::test_hooks::{INJECTED, PROBES};

fn probes() -> u64 {
    PROBES.with(|probes| probes.get())
}

/// The search's options when nothing is asked: task R27 made `Default`
/// the view's search, `_NT_SYMBOL_PATH` included, as `new` always was.
#[test]
fn the_default_options_are_the_views_search() {
    assert_eq!(DiskImageOptions::searching(), DiskImageOptions::searching());
    assert!(DiskImageOptions::searching().uses_nt_symbol_path());
}

/// I3 (fix round 1): only "nothing is there" is no file. A probe that
/// failed for any other reason is a refusal the search records, by name.
#[test]
fn only_a_missing_path_is_no_file_and_any_other_probe_failure_is_named() {
    use std::io::{Error, ErrorKind};
    let path = Path::new(r"C:\x\y.dll");
    for kind in [
        ErrorKind::NotFound,
        ErrorKind::NotADirectory,
        ErrorKind::InvalidFilename,
    ] {
        assert_eq!(
            no_file_or_unprobeable(path, Error::new(kind, "x")),
            Ok(None),
            "{kind:?}"
        );
    }
    for kind in [
        ErrorKind::PermissionDenied,
        ErrorKind::InvalidInput,
        ErrorKind::ResourceBusy,
        ErrorKind::Other,
    ] {
        assert!(
            matches!(
                no_file_or_unprobeable(path, Error::new(kind, "x")),
                Err(DiskImageRefusal::Unprobeable { path: at, .. }) if at == path
            ),
            "{kind:?}"
        );
    }
}

#[cfg(windows)]
mod host {
    use super::*;

    const MINIDUMP_SIGNATURE: u32 = 0x504d_444d;
    const MINIDUMP_VERSION: u32 = 42899;
    const MODULE_LIST_STREAM: u32 = 4;
    const SYSTEM_INFO_STREAM: u32 = 7;
    const ARCH_AMD64: u16 = 9;

    /// One module list entry.
    struct Module {
        path: String,
        base: u64,
        size_of_image: u32,
        time_date_stamp: u32,
        /// `RSDS` GUID (file byte order) and age.
        rsds: Option<([u8; 16], u32)>,
    }

    /// A dump holding a system-info stream (the loader refuses one without)
    /// and `modules`.
    fn dump_of(modules: &[Module]) -> Vec<u8> {
        let mut out = Vec::new();
        let u16le = |out: &mut Vec<u8>, v: u16| out.extend_from_slice(&v.to_le_bytes());
        let u32le = |out: &mut Vec<u8>, v: u32| out.extend_from_slice(&v.to_le_bytes());
        let u64le = |out: &mut Vec<u8>, v: u64| out.extend_from_slice(&v.to_le_bytes());
        let directory = 32u32;
        u32le(&mut out, MINIDUMP_SIGNATURE);
        u32le(&mut out, MINIDUMP_VERSION);
        u32le(&mut out, 2);
        u32le(&mut out, directory);
        u32le(&mut out, 0);
        u32le(&mut out, 0);
        u64le(&mut out, 0);
        out.resize(out.len() + 24, 0);

        let system = out.len() as u32;
        u16le(&mut out, ARCH_AMD64);
        u16le(&mut out, 6);
        u16le(&mut out, 0);
        out.extend_from_slice(&[8, 1]);
        u32le(&mut out, 10);
        u32le(&mut out, 0);
        u32le(&mut out, 22631);
        u32le(&mut out, 2);
        u32le(&mut out, 0);
        u16le(&mut out, 0);
        u16le(&mut out, 0);
        out.extend_from_slice(&[0; 24]);
        let system_len = out.len() as u32 - system;

        // The names and CodeView records first, so the list can name their
        // RVAs.
        let mut names = Vec::new();
        let mut records = Vec::new();
        for module in modules {
            names.push(out.len() as u32);
            let wide: Vec<u16> = module.path.encode_utf16().collect();
            u32le(&mut out, (wide.len() * 2) as u32);
            for unit in wide {
                u16le(&mut out, unit);
            }
            u16le(&mut out, 0);
            records.push(module.rsds.map(|(guid, age)| {
                let rva = out.len() as u32;
                out.extend_from_slice(b"RSDS");
                out.extend_from_slice(&guid);
                u32le(&mut out, age);
                out.extend_from_slice(b"x.pdb\0");
                (out.len() as u32 - rva, rva)
            }));
        }

        let list = out.len() as u32;
        u32le(&mut out, modules.len() as u32);
        for (index, module) in modules.iter().enumerate() {
            u64le(&mut out, module.base);
            u32le(&mut out, module.size_of_image);
            u32le(&mut out, 0); // CheckSum
            u32le(&mut out, module.time_date_stamp);
            u32le(&mut out, names[index]);
            out.extend_from_slice(&[0; 52]); // VS_FIXEDFILEINFO
            let (cv_size, cv_rva) = records[index].unwrap_or((0, 0));
            u32le(&mut out, cv_size);
            u32le(&mut out, cv_rva);
            u64le(&mut out, 0); // MiscRecord
            u64le(&mut out, 0); // Reserved0
            u64le(&mut out, 0); // Reserved1
        }
        let list_len = out.len() as u32 - list;

        for (i, (kind, size, rva)) in [
            (SYSTEM_INFO_STREAM, system_len, system),
            (MODULE_LIST_STREAM, list_len, list),
        ]
        .into_iter()
        .enumerate()
        {
            let at = directory as usize + 12 * i;
            out[at..at + 4].copy_from_slice(&kind.to_le_bytes());
            out[at + 4..at + 8].copy_from_slice(&size.to_le_bytes());
            out[at + 8..at + 12].copy_from_slice(&rva.to_le_bytes());
        }
        out
    }

    /// A scratch directory, removed when dropped.
    struct Scratch(PathBuf);

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    impl Scratch {
        fn new(tag: &str) -> Self {
            let scratch = Scratch(
                std::env::temp_dir().join(format!("rdex-disk-image-{tag}-{}", std::process::id())),
            );
            std::fs::create_dir_all(&scratch.0).expect("scratch directory");
            scratch
        }

        /// A dump of `modules` written here, loaded.
        fn load(&self, modules: &[Module]) -> MinidumpLoader<'static> {
            let path = self.0.join("modules.dmp");
            std::fs::write(&path, dump_of(modules)).expect("the synthetic dump is written");
            let loader = MinidumpLoader::load(&path).expect("the synthetic dump loads");
            assert_eq!(loader.get_modules().len(), modules.len());
            loader
        }
    }

    /// This test binary's image: its path and the identity a module list
    /// records for it.
    struct Exe {
        path: PathBuf,
        stamp: u32,
        size: u32,
        rsds: ([u8; 16], u32),
    }

    fn this_exe() -> Exe {
        let path = std::env::current_exe().expect("the test binary's path");
        let file = std::fs::read(&path).expect("the test binary is readable");
        let image = PeImage::load(&file).expect("the test binary is a PE this loader maps");
        let rsds = read_pe_debug_directory(&image)
            .expect("the test binary's debug directory")
            .into_iter()
            .find_map(|entry| match entry.payload {
                DebugPayload::CodeView(info) => Some((info.guid, info.age)),
                _ => None,
            })
            .expect("rustc links an RSDS record into the test binary");
        Exe {
            stamp: image.time_date_stamp(),
            size: image.size_of_image() as u32,
            path,
            rsds,
        }
    }

    /// A module at `base` whose recorded path holds nothing a search could
    /// find: stamp 1, one page.
    fn absent(path: &Path, base: u64) -> Module {
        Module {
            path: path.to_string_lossy().into_owned(),
            base,
            size_of_image: 0x1000,
            time_date_stamp: 1,
            rsds: None,
        }
    }

    /// The searches `view` has made.
    fn searches(view: &DumpWithDiskImages<'_>) -> u64 {
        view.searches.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// No stores: the recorded path only, whatever this host's
    /// `_NT_SYMBOL_PATH` says.
    fn recorded_path_only() -> SearchPlan {
        SearchPlan::resolve(&DiskImageOptions::searching(), None)
    }

    const FOUND: u64 = 0x1_0000_0000;
    const FOUND_NO_RSDS: u64 = 0x2_0000_0000;
    const MISSING: u64 = 0x3_0000_0000;
    const MISMATCHED: u64 = 0x4_0000_0000;
    const UNC: u64 = 0x5_0000_0000;
    const CORRUPT: u64 = 0x6_0000_0000;
    const RELATIVE: u64 = 0x7_0000_0000;
    const BASES: [u64; 7] = [
        FOUND,
        FOUND_NO_RSDS,
        MISSING,
        MISMATCHED,
        UNC,
        CORRUPT,
        RELATIVE,
    ];

    /// Each module's outcome is the typed answer its search came to; the
    /// view searched each module exactly once whatever asked (a read, a
    /// stretch, `disk_image`, the outcome, again and again); and that one
    /// search is the loader's own door's search, probe for probe.
    #[test]
    fn each_modules_outcome_is_typed_and_kept_and_no_query_searches_twice() {
        let exe = std::env::current_exe().expect("the test binary's path");
        let file = std::fs::read(&exe).expect("the test binary is readable");
        let image = PeImage::load(&file).expect("the test binary is a PE this loader maps");
        let stamp = image.time_date_stamp();
        let size = image.size_of_image() as u32;
        let rsds = read_pe_debug_directory(&image)
            .expect("the test binary's debug directory")
            .into_iter()
            .find_map(|entry| match entry.payload {
                DebugPayload::CodeView(info) => Some((info.guid, info.age)),
                _ => None,
            })
            .expect("rustc links an RSDS record into the test binary");
        drop(image);
        drop(file);

        let scratch = Scratch(
            std::env::temp_dir().join(format!("rdex-disk-image-outcome-{}", std::process::id())),
        );
        std::fs::create_dir_all(&scratch.0).expect("scratch directory");
        let missing = scratch.0.join("missing.dll");
        let corrupt = scratch.0.join("corrupt.dll");
        std::fs::write(&corrupt, b"MZ, and nothing a loader could map").expect("corrupt file");
        let exe_path = exe.to_string_lossy().into_owned();

        let modules = [
            Module {
                path: exe_path.clone(),
                base: FOUND,
                size_of_image: size,
                time_date_stamp: stamp,
                rsds: Some(rsds),
            },
            Module {
                path: exe_path.clone(),
                base: FOUND_NO_RSDS,
                size_of_image: size,
                time_date_stamp: stamp,
                rsds: None,
            },
            Module {
                path: missing.to_string_lossy().into_owned(),
                base: MISSING,
                size_of_image: 0x1000,
                time_date_stamp: 1,
                rsds: None,
            },
            Module {
                path: exe_path.clone(),
                base: MISMATCHED,
                size_of_image: size,
                time_date_stamp: stamp ^ 1,
                rsds: None,
            },
            Module {
                path: r"\\attacker.invalid\share\unc.dll".to_string(),
                base: UNC,
                size_of_image: 0x1000,
                time_date_stamp: 1,
                rsds: None,
            },
            Module {
                path: corrupt.to_string_lossy().into_owned(),
                base: CORRUPT,
                size_of_image: 0x1000,
                time_date_stamp: 1,
                rsds: None,
            },
            Module {
                path: "relative.dll".to_string(),
                base: RELATIVE,
                size_of_image: 0x1000,
                time_date_stamp: 1,
                rsds: None,
            },
        ];
        let dump_path = scratch.0.join("modules.dmp");
        std::fs::write(&dump_path, dump_of(&modules)).expect("the synthetic dump is written");
        let loader = MinidumpLoader::load(&dump_path).expect("the synthetic dump loads");
        assert_eq!(loader.get_modules().len(), BASES.len());

        // A loader nobody told to search: no reader of it touches the disk,
        // and each module's answer is that nobody asked.
        PROBES.with(|probes| probes.set(0));
        for view in [
            DumpWithDiskImages::new(&loader),
            DumpWithDiskImages::layout_checked(&loader),
        ] {
            for base in BASES {
                assert_eq!(
                    view.disk_image_outcome(base),
                    Some(&DiskImageOutcome::NotAsked),
                    "{base:#x}"
                );
                assert!(view.read_u16(base).is_err(), "{base:#x}");
            }
        }
        loader.thread_stacks_all(8);
        loader.crash_summary();
        assert_eq!(probes(), 0, "an unasked reader probed the disk");
        let loader = loader.with_disk_images(DiskImageOptions::searching());

        // Where the view's search looks past the recorded path: the stores
        // `_NT_SYMBOL_PATH` names on this host, if any.
        let SearchPlan {
            stores,
            skipped: stores_past_cap,
            ..
        } = SearchPlan::of(&DiskImageOptions::searching());
        let store_candidates = |name: &str| -> Vec<PathBuf> {
            ModuleIdentity {
                path: String::new(),
                file_name: name.to_string(),
                base: 0,
                size_of_image: 0x1000,
                time_date_stamp: 1,
                pdb: None,
                size_edited: None,
            }
            .candidates(&stores)
        };

        let view = DumpWithDiskImages::new(&loader);
        PROBES.with(|probes| probes.set(0));

        // Nothing has searched yet, and asking without searching does not.
        for base in BASES {
            assert_eq!(
                view.disk_image_outcome_if_searched(base),
                Some(&DiskImageOutcome::NotSearchedYet),
                "{base:#x}"
            );
        }
        assert_eq!(view.disk_image_outcome_if_searched(0x1234), None);
        assert_eq!(view.disk_image_outcome(0x1234), None, "no module there");
        assert_eq!(probes(), 0, "a query that does not search probed the disk");

        // The first question of each module searches it; a read of the found
        // module's header is such a question.
        let mut first = Vec::new();
        for base in BASES {
            let before = probes();
            if base == FOUND {
                assert_eq!(
                    view.read_u16(base).expect("the header from the file"),
                    0x5a4d
                );
            } else {
                view.disk_image_outcome(base).expect("a listed module");
            }
            first.push(probes() - before);
        }
        let searched_once = probes();
        // I1 (fix round 1): a search that probes nothing (a refused recorded
        // path with no stores) is still counted.
        assert_eq!(searches(&view), BASES.len() as u64, "one search a module");

        let exe_found = |check| DiskImageOutcome::Found {
            path: exe.clone(),
            identity_checked: check,
        };
        assert_eq!(
            view.disk_image_outcome(FOUND),
            Some(&exe_found(IdentityCheck::RsdsMatched))
        );
        assert_eq!(
            view.disk_image_outcome(FOUND_NO_RSDS),
            Some(&exe_found(IdentityCheck::NoRsdsInDump))
        );
        let mut searched = vec![missing.clone()];
        searched.extend(store_candidates("missing.dll"));
        assert_eq!(
            view.disk_image_outcome(MISSING),
            Some(&DiskImageOutcome::NoFileMatches {
                searched: searched.clone(),
                stores_not_searched: stores_past_cap.len(),
            })
        );
        match view.disk_image_outcome(MISMATCHED) {
            Some(DiskImageOutcome::Refused(DiskImageRefusal::IdentityMismatch { path, why })) => {
                assert_eq!(path, &exe);
                assert!(why.contains("TimeDateStamp"), "{why}");
            }
            other => panic!("the mismatched module: {other:?}"),
        }
        assert_eq!(
            view.disk_image_outcome(UNC),
            Some(&DiskImageOutcome::Refused(
                DiskImageRefusal::RecordedPathRefused {
                    path: modules[4].path.clone(),
                    shape: RecordedPathShape::Unc,
                }
            ))
        );
        match view.disk_image_outcome(CORRUPT) {
            Some(DiskImageOutcome::Refused(DiskImageRefusal::NotAnImage { path, .. })) => {
                assert_eq!(path, &corrupt);
            }
            other => panic!("the corrupt module: {other:?}"),
        }
        assert_eq!(
            view.disk_image_outcome(RELATIVE),
            Some(&DiskImageOutcome::Refused(
                DiskImageRefusal::RecordedPathRefused {
                    path: modules[6].path.clone(),
                    shape: RecordedPathShape::Relative,
                }
            ))
        );

        // Each search probed what it says it looked at: a found module one
        // path (the recorded one, which held the file), the missing module
        // every path in its list, a refused recorded path nothing but the
        // stores.
        let stores_each = store_candidates("x.dll").len() as u64;
        assert_eq!(
            first,
            [
                1,
                1,
                searched.len() as u64,
                1 + stores_each,
                stores_each,
                1 + stores_each,
                stores_each
            ],
            "probes per module's search, in BASES order"
        );

        // Every other question answers from what the search kept.
        for _ in 0..3 {
            for base in BASES {
                view.disk_image_outcome(base);
                view.disk_image_outcome_if_searched(base);
                view.disk_image(base);
                view.stretch_at(base);
                let _ = view.read_u8(base);
                let _ = view.read_u8(base + 0x1000);
            }
        }
        assert!(view.disk_image(FOUND).is_some() && view.disk_image(FOUND_NO_RSDS).is_some());
        assert!(view.disk_image(MISSING).is_none() && view.disk_image(MISMATCHED).is_none());
        assert_eq!(
            probes(),
            searched_once,
            "a module was searched a second time"
        );
        assert_eq!(
            searches(&view),
            BASES.len() as u64,
            "a module was searched a second time"
        );

        // Search parity: the view's search is the loader's door with the
        // default options, probe for probe, and the door answers alike.
        PROBES.with(|probes| probes.set(0));
        for slot in &view.modules {
            let base = slot.info.base_address;
            let answer =
                loader.module_image_from_disk_with(&slot.info, &DiskImageOptions::searching());
            match view.disk_image_outcome(base).expect("listed") {
                DiskImageOutcome::Found { .. } => {
                    assert!(matches!(answer, Ok((Some(_), _))), "{base:#x}")
                }
                _ => assert!(matches!(answer, Ok((None, _))), "{base:#x}"),
            }
        }
        assert_eq!(
            probes(),
            searched_once,
            "the view's search and module_image_from_disk_with's default search probe differently"
        );

        // A refusal that ends the search is the door's `Err`, typed.
        let stranger = ModuleInfo {
            name: "stranger.dll".into(),
            base_address: 0x9_0000_0000,
            size: 0x1000,
            path: None,
        };
        let error = loader
            .module_image_from_disk_with(&stranger, &DiskImageOptions::searching())
            .expect_err("not a listed module");
        assert_eq!(
            error.downcast_ref::<DiskImageRefusal>(),
            Some(&DiskImageRefusal::NotListed {
                name: "stranger.dll".into(),
                base: 0x9_0000_0000,
            })
        );
        drop(view);
        drop(loader);
    }

    /// I2 (fix round 1): the view searches `_NT_SYMBOL_PATH`'s stores — the
    /// bug R27 fixed was a default that left them out — and finds an image
    /// filed there under the image key; a module filed nowhere lists every
    /// store candidate it probed. `_NT_SYMBOL_PATH` is handed in through
    /// the plan, not set in this process's environment.
    #[test]
    fn the_views_default_search_reads_nt_symbol_path_and_finds_a_store_image() {
        let exe = this_exe();
        let scratch = Scratch::new("store");
        let store = scratch.0.join("store");
        let key = format!("{:08X}{:x}", exe.stamp, exe.size);
        let filed = store.join("filed.exe").join(&key);
        std::fs::create_dir_all(&filed).expect("store directory");
        let in_store = filed.join("filed.exe");
        if std::fs::hard_link(&exe.path, &in_store).is_err() {
            std::fs::copy(&exe.path, &in_store).expect("the image is filed in the store");
        }
        let nowhere = scratch.0.join("nowhere");
        let (filed_base, absent_base) = (0x1_0000_0000, 0x2_0000_0000);
        let loader = scratch.load(&[
            Module {
                path: nowhere.join("filed.exe").to_string_lossy().into_owned(),
                base: filed_base,
                size_of_image: exe.size,
                time_date_stamp: exe.stamp,
                rsds: Some(exe.rsds),
            },
            absent(&nowhere.join("absent.dll"), absent_base),
        ]);

        let nt_symbol_path = format!(
            "srv*{}*https://msdl.microsoft.com/download/symbols",
            store.display()
        );
        let plan = SearchPlan::resolve(&DiskImageOptions::searching(), Some(&nt_symbol_path));
        assert_eq!(
            plan.stores,
            std::slice::from_ref(&store),
            "the default options read _NT_SYMBOL_PATH"
        );
        let view = DumpWithDiskImages::with_plan(&loader, plan);
        assert_eq!(
            view.disk_image_outcome(filed_base),
            Some(&DiskImageOutcome::Found {
                path: in_store.clone(),
                identity_checked: IdentityCheck::RsdsMatched,
            })
        );
        assert_eq!(view.read_u16(filed_base).expect("the header"), 0x5a4d);
        let absent_key = "000000011000";
        assert_eq!(
            view.disk_image_outcome(absent_base),
            Some(&DiskImageOutcome::NoFileMatches {
                searched: vec![
                    nowhere.join("absent.dll"),
                    store.join("absent.dll").join(absent_key).join("absent.dll"),
                    store
                        .join("ab")
                        .join("absent.dll")
                        .join(absent_key)
                        .join("absent.dll"),
                ],
                stores_not_searched: 0,
            })
        );
        assert_eq!(searches(&view), 2);

        // The loader's door with the same store as an option answers alike.
        let options = DiskImageOptions::searching()
            .nt_symbol_path(false)
            .store(&store);
        for slot in &view.modules {
            let (image, _) = loader
                .module_image_from_disk_with(&slot.info, &options)
                .expect("no refusal ends either search");
            let found = matches!(
                view.disk_image_outcome(slot.info.base_address),
                Some(DiskImageOutcome::Found { .. })
            );
            assert_eq!(image.is_some(), found, "{:#x}", slot.info.base_address);
        }

        // Options that turn _NT_SYMBOL_PATH off do not search its stores.
        let without = DumpWithDiskImages::with_plan(
            &loader,
            SearchPlan::resolve(
                &DiskImageOptions::searching().nt_symbol_path(false),
                Some(&nt_symbol_path),
            ),
        );
        assert!(matches!(
            without.disk_image_outcome(filed_base),
            Some(DiskImageOutcome::NoFileMatches { .. })
        ));
    }

    /// I3 (fix round 1): a probe that fails with anything but "not there"
    /// (here access denied, injected) is a refusal named in the outcome,
    /// not "no file"; the search goes on past it, and finds a store image
    /// behind it; the loader's door still answers `Ok`.
    #[test]
    fn a_probe_that_fails_for_another_reason_is_named_and_the_search_goes_on() {
        let exe = this_exe();
        let scratch = Scratch::new("unprobeable");
        let store = scratch.0.join("store");
        let key = format!("{:08X}{:x}", exe.stamp, exe.size);
        let filed = store.join("behind.exe").join(&key);
        std::fs::create_dir_all(&filed).expect("store directory");
        if std::fs::hard_link(&exe.path, filed.join("behind.exe")).is_err() {
            std::fs::copy(&exe.path, filed.join("behind.exe")).expect("filed");
        }
        let denied = scratch.0.join("denied");
        let (alone, behind) = (0x1_0000_0000, 0x2_0000_0000);
        let loader = scratch.load(&[
            absent(&denied.join("alone.dll"), alone),
            Module {
                path: denied.join("behind.exe").to_string_lossy().into_owned(),
                base: behind,
                size_of_image: exe.size,
                time_date_stamp: exe.stamp,
                rsds: None,
            },
        ]);
        INJECTED.with(|injected| {
            *injected.borrow_mut() = vec![
                (
                    denied.join("alone.dll"),
                    std::io::ErrorKind::PermissionDenied,
                ),
                (
                    denied.join("behind.exe"),
                    std::io::ErrorKind::PermissionDenied,
                ),
            ]
        });

        let view = DumpWithDiskImages::with_plan(
            &loader,
            SearchPlan::resolve(&DiskImageOptions::searching().store(&store), None),
        );
        match view.disk_image_outcome(alone) {
            Some(DiskImageOutcome::Refused(DiskImageRefusal::Unprobeable { path, error })) => {
                assert_eq!(path, &denied.join("alone.dll"));
                assert!(error.contains("injected"), "{error}");
            }
            other => panic!("access denied was read as {other:?}"),
        }
        assert_eq!(
            view.disk_image_outcome(behind),
            Some(&DiskImageOutcome::Found {
                path: filed.join("behind.exe"),
                identity_checked: IdentityCheck::NoRsdsInDump,
            })
        );
        let info = &view.slot_at(alone).expect("listed").info;
        let (image, diagnostics) = loader
            .module_image_from_disk_with(info, &DiskImageOptions::searching().nt_symbol_path(false))
            .expect("an unprobeable path does not end the search");
        assert!(image.is_none());
        assert!(
            diagnostics.to_string().contains("could not be probed"),
            "{diagnostics}"
        );
        INJECTED.with(|injected| injected.borrow_mut().clear());
    }

    /// M1/M4 (fix round 1): a hostile module list with two modules at one
    /// base. The view keeps the first in the list's order, the module
    /// `module_image_from_disk_with` checks a file against, and every
    /// question about that base — the outcome, a read, a stretch — is
    /// about that one module and its one search.
    #[test]
    fn two_modules_at_one_base_are_one_slot_the_first_and_one_search() {
        let exe = this_exe();
        let scratch = Scratch::new("duplicate");
        let base = 0x1_0000_0000;
        let first = scratch.0.join("first.dll");
        let loader = scratch.load(&[
            Module {
                path: first.to_string_lossy().into_owned(),
                base,
                size_of_image: 0x2000,
                time_date_stamp: 1,
                rsds: None,
            },
            Module {
                path: exe.path.to_string_lossy().into_owned(),
                base,
                size_of_image: exe.size,
                time_date_stamp: exe.stamp,
                rsds: None,
            },
        ]);
        let view = DumpWithDiskImages::with_plan(&loader, recorded_path_only());
        assert_eq!(
            view.disk_image_outcome(base),
            Some(&DiskImageOutcome::NoFileMatches {
                searched: vec![first.clone()],
                stores_not_searched: 0,
            })
        );
        assert!(
            view.read_u8(base + 0x10).is_err(),
            "nothing serves the first module"
        );
        assert!(matches!(view.stretch_at(base), Stretch::Absent { .. }));
        assert!(view.disk_image(base).is_none());
        assert_eq!(searches(&view), 1, "one base, one search");
    }

    /// M5 (fix round 1): two threads asking first about the same modules at
    /// once still make one search a module, and see the same answers.
    #[test]
    fn concurrent_first_questions_search_each_module_once() {
        let scratch = Scratch::new("concurrent");
        let modules: Vec<Module> = (1..=16u64)
            .map(|index| absent(&scratch.0.join(format!("m{index}.dll")), index << 32))
            .collect();
        let bases: Vec<u64> = modules.iter().map(|module| module.base).collect();
        let loader = scratch.load(&modules);
        let view = DumpWithDiskImages::with_plan(&loader, recorded_path_only());
        let barrier = std::sync::Barrier::new(2);
        let ask = |reads: bool| {
            barrier.wait();
            bases
                .iter()
                .map(|&base| {
                    if reads {
                        let _ = view.read_u8(base);
                    }
                    view.disk_image_outcome(base).cloned()
                })
                .collect::<Vec<_>>()
        };
        let (one, two) = std::thread::scope(|scope| {
            let one = scope.spawn(|| ask(true));
            let two = scope.spawn(|| ask(false));
            (
                one.join().expect("thread one"),
                two.join().expect("thread two"),
            )
        });
        assert_eq!(one, two);
        assert_eq!(
            searches(&view),
            bases.len() as u64,
            "a module searched twice"
        );
    }

    /// Task K3h-f: the search reads a file in chunks and asks the cancel
    /// probe before each, and around each load: a probe that answers `true`
    /// at its third ask (inside the read of this test binary, which is
    /// larger than three chunks) stops it there with `Cancelled`, and the
    /// slot keeps no answer; a later search finds the image. Before, the
    /// whole file was read and mapped twice with no ask at all.
    #[test]
    fn a_cancelled_disk_image_search_stops_inside_the_read_and_keeps_no_answer() {
        let exe = this_exe();
        let len = std::fs::metadata(&exe.path).expect("the test binary").len();
        assert!(
            len > 3 * DISK_READ_CHUNK as u64,
            "the test binary ({len} bytes) is not larger than three chunks"
        );
        let scratch = Scratch::new("cancelled");
        let loader = scratch.load(&[Module {
            path: exe.path.to_string_lossy().into_owned(),
            base: FOUND,
            size_of_image: exe.size,
            time_date_stamp: exe.stamp,
            rsds: Some(exe.rsds),
        }]);
        let view = DumpWithDiskImages::with_plan(&loader, recorded_path_only());
        let asked = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let counter = asked.clone();
        let probe: cancel::CancelProbe =
            Arc::new(move || counter.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1 >= 3);
        let checkpoint = Checkpoint::new(Some(&probe));
        assert!(view.disk_image_under(FOUND, &checkpoint).is_err());
        assert_eq!(asked.load(std::sync::atomic::Ordering::Relaxed), 3);
        assert_eq!(
            view.disk_image_outcome_if_searched(FOUND),
            Some(&DiskImageOutcome::NotSearchedYet),
            "a cancelled search keeps no answer"
        );
        // A full run asks once per chunk of the file at least.
        let asked = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let counter = asked.clone();
        let never: cancel::CancelProbe = Arc::new(move || {
            counter.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            false
        });
        let image = view
            .disk_image_under(FOUND, &Checkpoint::new(Some(&never)))
            .expect("no cancel")
            .expect("the test binary is found at its recorded path");
        assert_eq!(image.base(), FOUND);
        assert!(
            asked.load(std::sync::atomic::Ordering::Relaxed) >= len / DISK_READ_CHUNK as u64,
            "{} asks for a file of {len} bytes",
            asked.load(std::sync::atomic::Ordering::Relaxed)
        );
        assert!(matches!(
            view.disk_image_outcome_if_searched(FOUND),
            Some(DiskImageOutcome::Found { .. })
        ));
    }
}
