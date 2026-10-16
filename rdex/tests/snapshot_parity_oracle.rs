//! The process snapshot's dump leg of the parity oracle (task ARCH-AUDIT-2a1,
//! brief step 5, legs (a) to (g)).
//!
//! Each leg builds a snapshot from parts: a sample module's file, mapped at a
//! base other than its own by `PeImage::load_at`, is written to a piece file,
//! and the pages the leg captures become `PieceMemory` pieces of it; the
//! module's recorded path is the file itself, so the snapshot's disk-image
//! search finds it. The truth is the file: what a byte of it is, the
//! snapshot's origin must say, and what the origin is, a read must honour.
//!
//! * (a) everything captured: every preset reads exactly the file's bytes;
//! * (b) a writable page not captured: `FileInitial(Writable)`, served by
//!   `IMAGE` only;
//! * (c) a read-only page not captured: `FileInferred`, served by `IMAGE` and
//!   `IMAGE_STATIC`, refused by `CURRENT`;
//! * (d) a captured section table that differs from the file's: the file is
//!   set aside (`SetAsideByLayout`, `PE0262`), the uncaptured bytes `NoFile`;
//! * (e) captured bytes changed against the file: `Modified` outside every
//!   loader-written range, `Explained(Iat)` in the IAT, `Modified` (not
//!   `Data`) in a section both writable and executable;
//! * (f) a producer's edits: `.idata2` appended past `SizeOfImage`,
//!   `SizeOfImage` raised, `ImageBase` rewritten — declared, and undeclared;
//! * (g) for every span of every module of the legs, and each preset: a read
//!   succeeds exactly when the set accepts the span's origin, and
//!   `stretch_at` agrees.
//!
//! Gate: `RDEX_REQUIRE_SNAPSHOT_PARITY_ORACLE=1`; Windows x86-64 only (the
//! sample modules are this host's System32 and SysWOW64 files).

#[path = "dump_fixture/mod.rs"]
#[allow(unused_imports)]
mod dump_fixture;
#[path = "pe_fixture/mod.rs"]
mod pe_fixture;
#[path = "shared_tmp/mod.rs"]
mod shared_tmp;
#[path = "synth_dump/mod.rs"]
mod synth_dump;

const STRICT: &str = "RDEX_REQUIRE_SNAPSHOT_PARITY_ORACLE";

#[test]
fn the_snapshot_parity_oracle_needs_a_windows_x86_64_host() {
    if dump_fixture::skip_unless_windows_x64(STRICT) {
        return;
    }
    #[cfg(all(windows, target_arch = "x86_64"))]
    let () = oracle::COMPILED;
}

#[cfg(all(windows, target_arch = "x86_64"))]
mod oracle {
    pub(super) const COMPILED: () = ();

    use std::collections::BTreeMap;
    use std::path::{Path, PathBuf};
    use std::sync::Mutex;

    use rdex::byte_source::{ByteSource as _, Chunk};
    use rdex::origin::{InitialKind, Origin, OriginSet, ProducerEdit, ProducerEditKind};
    use rdex::piece_memory::{AddressWidth, Piece, PieceMemory};
    use rdex::process_snapshot::{
        LayoutCheck, ModulePart, PieceRef, ProcessSnapshot, RegionKind, RegionState, SnapshotParts,
        SnapshotRegion,
    };
    use rdex::{
        DiskImageOptions, DiskImageOutcome, DiskImageRefusal, IdentityCheck, PeImage,
        ProcessArchitecture,
    };
    use remu64::Permission;
    use remu64::memory::{MemoryTrait, Stretch};

    use super::pe_fixture::{
        Fixture, IMAGE_SCN_CNT_CODE, IMAGE_SCN_CNT_INITIALIZED_DATA, IMAGE_SCN_MEM_EXECUTE,
        IMAGE_SCN_MEM_READ, IMAGE_SCN_MEM_WRITE, Library, Section, Wanted, build_import_blob,
    };
    use super::shared_tmp;

    /// Floors, measured at the first green (2026-10-16): modules per leg.
    const MIN_SYSTEM_MODULES: usize = 5;
    /// Spans leg (g) checks over all legs, at least: 137 at the first green;
    /// the System32 files' section counts move with Windows updates, so the
    /// floor is held a little below.
    const MIN_SPANS_CHECKED: usize = 120;

    /// What every leg found, for leg (g) and the floors.
    #[derive(Default)]
    struct Tally {
        /// Spans per origin, by name.
        spans: BTreeMap<String, usize>,
        /// Spans checked.
        checked: usize,
        /// Disagreements, each named (cap 0).
        failures: Vec<String>,
        /// Modules a leg skipped, each named (cap 0).
        skipped: Vec<String>,
        /// Modules per leg.
        modules: BTreeMap<&'static str, usize>,
    }

    static TALLY: Mutex<Option<Tally>> = Mutex::new(None);

    fn with_tally<R>(f: impl FnOnce(&mut Tally) -> R) -> R {
        let mut guard = TALLY.lock().unwrap_or_else(|poison| poison.into_inner());
        f(guard.get_or_insert_with(Tally::default))
    }

    fn class(origin: Origin) -> String {
        match origin {
            Origin::FileInitial(InitialKind::LoaderWritten(_)) => {
                "FileInitial(LoaderWritten)".to_string()
            }
            Origin::ProducerEdit(_) => "ProducerEdit".to_string(),
            other => format!("{other:?}"),
        }
    }

    // -----------------------------------------------------------------------
    // Building a dump-like source
    // -----------------------------------------------------------------------

    /// A module file mapped at `base`, its image bytes written to a piece
    /// file in `dir`.
    struct Sample {
        /// The file the search will find.
        path: PathBuf,
        name: String,
        image: PeImage,
        base: u64,
        size: u64,
        /// The mapped image's bytes, as written to `pieces`.
        bytes: Vec<u8>,
        pieces: PathBuf,
    }

    fn sample(path: &Path, base: u64, dir: &Path, tag: &str) -> Sample {
        let file = std::fs::read(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        let image = PeImage::load_at(&file, base)
            .unwrap_or_else(|e| panic!("{} at {base:#x}: {e:#}", path.display()));
        let size = image.size_of_image();
        let bytes = image
            .image()
            .get(0..size as usize)
            .expect("a loaded file spans its image")
            .into_owned();
        let pieces = dir.join(format!("{tag}.pieces"));
        std::fs::write(&pieces, &bytes).expect("the piece file is written");
        Sample {
            path: path.to_path_buf(),
            name: path.file_name().unwrap().to_string_lossy().into_owned(),
            image,
            base,
            size,
            bytes,
            pieces,
        }
    }

    /// The ranges of the mapped image the host commits: every chunk but
    /// `Unmapped` (the tail and the slack), as RVA runs.
    fn committed(image: &PeImage) -> Vec<(u64, u64)> {
        let len = image.size_of_image();
        let mut runs: Vec<(u64, u64)> = Vec::new();
        let mut at = 0;
        while at < len {
            let chunk = image.chunk_at(at, len - at);
            let n = chunk.len().max(1).min(len - at);
            if !matches!(chunk, Chunk::Unmapped(_)) {
                match runs.last_mut() {
                    Some(last) if last.1 == at => last.1 = at + n,
                    _ => runs.push((at, at + n)),
                }
            }
            at += n;
        }
        runs
    }

    /// `runs` minus `[from, to)`.
    fn without(runs: &[(u64, u64)], from: u64, to: u64) -> Vec<(u64, u64)> {
        let mut out = Vec::new();
        for &(start, end) in runs {
            if start < from.min(end) {
                out.push((start, from.min(end)));
            }
            if to.max(start) < end {
                out.push((to.max(start), end));
            }
        }
        out
    }

    fn pieces_of(sample: &Sample, runs: &[(u64, u64)]) -> Vec<Piece> {
        runs.iter()
            .map(|&(start, end)| {
                Piece::new(
                    sample.base + start,
                    end - start,
                    &sample.pieces,
                    start,
                    Permission::READ,
                )
            })
            .collect()
    }

    fn files() -> DiskImageOptions {
        DiskImageOptions::new().nt_symbol_path(false)
    }

    fn snapshot_of(
        architecture: ProcessArchitecture,
        width: AddressWidth,
        pieces: Vec<Piece>,
        modules: Vec<ModulePart>,
        regions: Option<Vec<SnapshotRegion>>,
    ) -> ProcessSnapshot {
        let memory = PieceMemory::map(pieces, width).expect("the pieces map");
        let mut parts = SnapshotParts::new(architecture, width)
            .memory(memory)
            .files(files());
        for module in modules {
            parts = parts.module(module);
        }
        if let Some(regions) = regions {
            parts = parts.regions(regions);
        }
        ProcessSnapshot::from_parts(parts).expect("the parts make a snapshot")
    }

    fn part_of(sample: &Sample) -> ModulePart {
        ModulePart::new(sample.base, sample.size, sample.name.clone())
            .recorded_path(sample.path.to_string_lossy().into_owned())
    }

    fn run_dir(leg: &str) -> PathBuf {
        let dir = shared_tmp::process_directory("snapshot-parity-").join(leg);
        std::fs::create_dir_all(&dir).expect("the leg's directory");
        dir
    }

    const SYSTEM64: [&str; 4] = [
        r"C:\Windows\System32\kernel32.dll",
        r"C:\Windows\System32\user32.dll",
        r"C:\Windows\System32\combase.dll",
        r"C:\Windows\System32\KernelBase.dll",
    ];
    const SYSTEM32: [&str; 1] = [r"C:\Windows\SysWOW64\kernel32.dll"];

    /// The samples of a leg: the System32 modules at 64-bit bases, and the
    /// SysWOW64 one at a 32-bit base.
    fn samples(dir: &Path, leg: &str) -> Vec<(Sample, ProcessArchitecture, AddressWidth)> {
        let mut out = Vec::new();
        for (i, path) in SYSTEM64.iter().enumerate() {
            let base = 0x7ff6_0000_0000u64 + (i as u64) * 0x0100_0000;
            out.push((
                sample(Path::new(path), base, dir, &format!("{leg}-64-{i}")),
                ProcessArchitecture::X64,
                AddressWidth::Bits64,
            ));
        }
        for (i, path) in SYSTEM32.iter().enumerate() {
            let base = 0x6000_0000u64 + (i as u64) * 0x0100_0000;
            out.push((
                sample(Path::new(path), base, dir, &format!("{leg}-32-{i}")),
                ProcessArchitecture::X86,
                AddressWidth::Bits32,
            ));
        }
        out
    }

    // -----------------------------------------------------------------------
    // Leg (g): origin <=> read
    // -----------------------------------------------------------------------

    const PRESETS: [(&str, OriginSet); 3] = [
        ("CURRENT", OriginSet::CURRENT),
        ("IMAGE_STATIC", OriginSet::IMAGE_STATIC),
        ("IMAGE", OriginSet::IMAGE),
    ];

    /// Every span of `[from, to)` by `origin_at`, each held to every preset:
    /// a read at its first byte, its last and over it all succeeds exactly
    /// when the set accepts the origin, and `stretch_at` says the same and
    /// ends no later than the span. Returns the spans.
    fn origin_agrees_with_read(
        snapshot: &ProcessSnapshot,
        from: u64,
        to: u64,
        label: &str,
    ) -> Vec<rdex::origin::OriginSpan> {
        let mut spans = Vec::new();
        let mut at = from;
        while at < to {
            let span = snapshot.origin_at(at);
            if span.start > at || span.end <= at {
                with_tally(|t| {
                    t.failures.push(format!(
                        "{label}: origin_at({at:#x}) answered [{:#x}, {:#x}), which does not hold it",
                        span.start, span.end
                    ))
                });
                return spans;
            }
            let end = span.end.min(to);
            for (name, set) in PRESETS {
                let accepted = set.accepts(span.origin);
                let memory = snapshot.memory(set);
                let mut byte = [0u8; 1];
                let first = memory.read(at, &mut byte).is_ok();
                let last = memory.read(end - 1, &mut byte).is_ok();
                let mut whole = vec![0u8; (end - at).min(1 << 22) as usize];
                let all = memory.read(at, &mut whole).is_ok();
                let stretch = memory.stretch_at(at);
                let (held, stretch_end) = match stretch {
                    Stretch::Held { end } | Stretch::Zero { end } => (true, end),
                    Stretch::Absent { end } => (false, end),
                    _ => (false, u64::MAX),
                };
                if first != accepted || last != accepted || all != accepted {
                    with_tally(|t| {
                        t.failures.push(format!(
                            "{label}: [{at:#x}, {end:#x}) is {:?}; {name} {} it, and the reads at its first byte, its last and over it gave {first}, {last}, {all}",
                            span.origin,
                            if accepted { "accepts" } else { "refuses" }
                        ))
                    });
                }
                if held != accepted || stretch_end > span.end {
                    with_tally(|t| {
                        t.failures.push(format!(
                            "{label}: [{at:#x}, {:#x}) is {:?}; {name}'s stretch_at answered {stretch:?}",
                            span.end, span.origin
                        ))
                    });
                }
            }
            with_tally(|t| {
                *t.spans.entry(class(span.origin)).or_default() += 1;
                t.checked += 1;
            });
            spans.push(span);
            at = end;
        }
        spans
    }

    // -----------------------------------------------------------------------
    // Legs (a) to (c)
    // -----------------------------------------------------------------------

    /// (a): everything the host commits captured, identity holding, no
    /// difference: every preset reads exactly the file's bytes, and every
    /// byte of the module is `Captured` or (the tail and slack) `Reserved`.
    fn a_everything_captured_reads_as_the_file_under_every_preset() {
        let dir = run_dir("a");
        let mut modules = 0;
        for (sample, architecture, width) in samples(&dir, "a") {
            let runs = committed(&sample.image);
            let regions = vec![
                SnapshotRegion::new(0x10_0000, 0x2000, RegionState::Committed)
                    .kind(RegionKind::Private)
                    .protect(0x04),
                SnapshotRegion::new(0x10_2000, 0x2000, RegionState::Reserved),
                SnapshotRegion::new(0x10_4000, 0x1000, RegionState::Free),
                SnapshotRegion::new(sample.base, sample.size, RegionState::Committed)
                    .kind(RegionKind::Image),
            ];
            let snapshot = snapshot_of(
                architecture,
                width,
                pieces_of(&sample, &runs),
                vec![part_of(&sample)],
                Some(regions),
            );
            let label = format!("(a) {}", sample.name);
            let spans =
                origin_agrees_with_read(&snapshot, sample.base, sample.base + sample.size, &label);
            origin_agrees_with_read(&snapshot, 0x10_0000, 0x10_5000, &format!("{label} outside"));
            for span in &spans {
                if !matches!(span.origin, Origin::Captured | Origin::Reserved) {
                    with_tally(|t| {
                        t.failures.push(format!(
                            "{label}: [{:#x}, {:#x}) is {:?}, everything was captured",
                            span.start, span.end, span.origin
                        ))
                    });
                }
                if span.origin != Origin::Captured {
                    continue;
                }
                for (name, set) in PRESETS {
                    let mut bytes = vec![0u8; (span.end - span.start) as usize];
                    snapshot.memory(set).read(span.start, &mut bytes).unwrap();
                    let rva = (span.start - sample.base) as usize;
                    if bytes != sample.bytes[rva..rva + bytes.len()] {
                        with_tally(|t| {
                            t.failures.push(format!(
                                "{label}: {name} read [{:#x}, {:#x}) and it is not the file's",
                                span.start, span.end
                            ))
                        });
                    }
                }
            }
            assert!(
                matches!(
                    snapshot
                        .module_at(sample.base)
                        .unwrap()
                        .file_outcome_if_searched(),
                    DiskImageOutcome::NotSearchedYet | DiskImageOutcome::Found { .. }
                ),
                "{label}"
            );
            modules += 1;
        }
        with_tally(|t| t.modules.insert("a", modules));
        assert!(
            modules >= MIN_SYSTEM_MODULES,
            "(a) floor: {modules} modules"
        );
    }

    /// The first section of `image` whose characteristics, masked by `mask`,
    /// are `want`, at least a page long: its RVA and mapped size.
    fn section_where(image: &PeImage, mask: u32, want: u32) -> Option<(u32, u32)> {
        image
            .sections()
            .iter()
            .find(|s| {
                s.characteristics & mask == want && s.mapped_size >= 0x1000 && s.raw_size >= 0x1000
            })
            .map(|s| (s.rva, s.mapped_size))
    }

    /// (b) and (c): one page not captured, of a writable section and of a
    /// read-only code section.
    fn b_and_c_an_uncaptured_page_is_served_by_the_sets_its_origin_belongs_to() {
        let dir = run_dir("bc");
        let mut modules = 0;
        for (sample, architecture, width) in samples(&dir, "bc") {
            let label = format!("(b, c) {}", sample.name);
            let writable = section_where(&sample.image, IMAGE_SCN_MEM_WRITE, IMAGE_SCN_MEM_WRITE);
            let code = section_where(
                &sample.image,
                IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_WRITE,
                IMAGE_SCN_MEM_EXECUTE,
            );
            let (Some((data_rva, _)), Some((code_rva, code_size))) = (writable, code) else {
                with_tally(|t| {
                    t.skipped
                        .push(format!("{label}: no writable or no code section of a page"))
                });
                continue;
            };
            let data_page = u64::from(data_rva);
            let code_page = u64::from(code_rva + ((code_size / 2) & !0xfff));
            let runs = without(
                &without(&committed(&sample.image), data_page, data_page + 0x1000),
                code_page,
                code_page + 0x1000,
            );
            let snapshot = snapshot_of(
                architecture,
                width,
                pieces_of(&sample, &runs),
                vec![part_of(&sample)],
                None,
            );
            let not_yet = snapshot.origin_at_if_searched(sample.base + data_page);
            assert_eq!(not_yet.origin, Origin::FileNotSearchedYet, "{label}");
            let data = snapshot.origin_at(sample.base + data_page);
            let text = snapshot.origin_at(sample.base + code_page);
            let mut wrong = Vec::new();
            if data.origin != Origin::FileInitial(InitialKind::Writable)
                && !matches!(
                    data.origin,
                    Origin::FileInitial(InitialKind::LoaderWritten(_))
                )
            {
                wrong.push(format!("the writable page is {:?}", data.origin));
            }
            if text.origin != Origin::FileInferred
                && !matches!(
                    text.origin,
                    Origin::FileInitial(InitialKind::LoaderWritten(_))
                )
            {
                wrong.push(format!("the code page is {:?}", text.origin));
            }
            let read = |set: OriginSet, at: u64| {
                let mut word = [0u8; 8];
                snapshot.memory(set).read(at, &mut word).ok().map(|()| word)
            };
            let file_word = |rva: u64| -> [u8; 8] {
                sample.bytes[rva as usize..rva as usize + 8]
                    .try_into()
                    .unwrap()
            };
            let data_at = sample.base + data.start.max(sample.base + data_page) - sample.base;
            let text_at = text.start.max(sample.base + code_page);
            if data.origin == Origin::FileInitial(InitialKind::Writable) {
                if read(OriginSet::IMAGE, data_at) != Some(file_word(data_at - sample.base)) {
                    wrong.push("IMAGE does not serve the writable page as the file".into());
                }
                if read(OriginSet::IMAGE_STATIC, data_at).is_some()
                    || read(OriginSet::CURRENT, data_at).is_some()
                {
                    wrong.push("IMAGE_STATIC or CURRENT serves the writable page".into());
                }
            }
            if text.origin == Origin::FileInferred {
                for set in [OriginSet::IMAGE, OriginSet::IMAGE_STATIC] {
                    if read(set, text_at) != Some(file_word(text_at - sample.base)) {
                        wrong.push(format!("{set:?} does not serve the code page as the file"));
                    }
                }
                if read(OriginSet::CURRENT, text_at).is_some() {
                    wrong.push("CURRENT serves the code page".into());
                }
            }
            if !wrong.is_empty() {
                with_tally(|t| t.failures.push(format!("{label}: {}", wrong.join("; "))));
            }
            origin_agrees_with_read(&snapshot, sample.base, sample.base + sample.size, &label);
            modules += 1;
        }
        with_tally(|t| t.modules.insert("bc", modules));
        assert!(
            modules >= MIN_SYSTEM_MODULES,
            "(b, c) floor: {modules} modules"
        );
    }

    // -----------------------------------------------------------------------
    // Leg (d)
    // -----------------------------------------------------------------------

    /// (d): the captured section table differs from the file's (one section's
    /// characteristics changed in the captured header): the file is set
    /// aside, every uncaptured byte is `NoFile`, and `PE0262` says why.
    fn d_a_captured_section_table_that_differs_sets_the_file_aside() {
        let dir = run_dir("d");
        let mut modules = 0;
        for (mut sample, architecture, width) in samples(&dir, "d") {
            let label = format!("(d) {}", sample.name);
            let e_lfanew =
                u32::from_le_bytes(sample.bytes[0x3c..0x40].try_into().unwrap()) as usize;
            let optional_size = u16::from_le_bytes(
                sample.bytes[e_lfanew + 20..e_lfanew + 22]
                    .try_into()
                    .unwrap(),
            ) as usize;
            let first_characteristics = e_lfanew + 24 + optional_size + 36;
            sample.bytes[first_characteristics] ^= 0x40;
            std::fs::write(&sample.pieces, &sample.bytes).unwrap();
            let Some((code_rva, _)) =
                section_where(&sample.image, IMAGE_SCN_MEM_EXECUTE, IMAGE_SCN_MEM_EXECUTE)
            else {
                with_tally(|t| t.skipped.push(format!("{label}: no code section")));
                continue;
            };
            let page = u64::from(code_rva);
            let runs = without(&committed(&sample.image), page, page + 0x1000);
            let snapshot = snapshot_of(
                architecture,
                width,
                pieces_of(&sample, &runs),
                vec![part_of(&sample)],
                None,
            );
            let span = snapshot.origin_at(sample.base + page);
            let module = snapshot.module_at(sample.base).unwrap();
            let outcome = module.file_outcome_if_searched().clone();
            let diagnostics = snapshot
                .module_diagnostics(sample.base)
                .cloned()
                .unwrap_or_default();
            let coded = diagnostics.iter().any(|d| d.code == "PE0262");
            if span.origin != Origin::NoFile
                || !matches!(outcome, DiskImageOutcome::SetAsideByLayout { .. })
                || !coded
            {
                with_tally(|t| {
                    t.failures.push(format!(
                        "{label}: the uncaptured page is {:?}, the outcome {outcome:?}, PE0262 {}",
                        span.origin,
                        if coded { "given" } else { "MISSING" }
                    ))
                });
            }
            origin_agrees_with_read(&snapshot, sample.base, sample.base + sample.size, &label);
            modules += 1;
        }
        with_tally(|t| t.modules.insert("d", modules));
        assert!(
            modules >= MIN_SYSTEM_MODULES,
            "(d) floor: {modules} modules"
        );
    }

    // -----------------------------------------------------------------------
    // Leg (e), and the synthetic module (f) shares
    // -----------------------------------------------------------------------

    const IMPORTS_RVA: u32 = 0x4000;
    const RWX_RVA: u32 = 0x5000;
    const SYNTH_SIZE: u32 = 0x6000;

    /// A synthetic x64 DLL: `.text`, `.rdata`, `.data`, `.idata` (one IAT
    /// slot) and a section both writable and executable.
    fn synthetic() -> (Vec<u8>, u32) {
        let imports = build_import_blob(
            IMPORTS_RVA,
            8,
            &[Library::new("kernel32.dll", &[Wanted::Name("Sleep")])],
        );
        let file = Fixture::x64()
            .size_of_image(SYNTH_SIZE)
            .section(Section::text(vec![0xC3; 0x200]))
            .section(Section::rdata(vec![0x5A; 0x200]))
            .section(Section::data(vec![0x44; 0x200]))
            .section(Section::new(
                ".idata",
                IMPORTS_RVA,
                IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ,
                imports.bytes.clone(),
            ))
            .directory(1, imports.directory_rva, imports.directory_size)
            .section(Section::new(
                ".rwx",
                RWX_RVA,
                IMAGE_SCN_CNT_CODE
                    | IMAGE_SCN_MEM_READ
                    | IMAGE_SCN_MEM_WRITE
                    | IMAGE_SCN_MEM_EXECUTE,
                vec![0x90; 0x200],
            ))
            .build();
        (file, imports.slot_of("Sleep"))
    }

    /// (e): captured bytes changed against the file: `.rdata` is `Modified`,
    /// the IAT slot `Explained(Iat)`, `.data` `Data`, the RWX section
    /// `Modified`.
    fn e_a_captured_change_is_classified_by_the_origin_table() {
        let dir = run_dir("e");
        let (file, iat_slot) = synthetic();
        let path = dir.join("synthetic_e.dll");
        std::fs::write(&path, &file).unwrap();
        let base = Fixture::x64().image_base;
        let mut sample = sample(&path, base, &dir, "e");
        let changes = [
            (0x2010u32, "modified"),
            (iat_slot, "explained: IAT"),
            (0x3010, "data"),
            (RWX_RVA + 0x10, "modified"),
        ];
        for (rva, _) in changes {
            sample.bytes[rva as usize] ^= 0xff;
        }
        std::fs::write(&sample.pieces, &sample.bytes).unwrap();
        let runs = committed(&sample.image);
        let snapshot = snapshot_of(
            ProcessArchitecture::X64,
            AddressWidth::Bits64,
            pieces_of(&sample, &runs),
            vec![part_of(&sample)],
            None,
        );
        let found = snapshot.differences_for_oracle(base);
        let expected: Vec<(u32, u32, String)> = changes
            .iter()
            .map(|&(rva, verdict)| (rva, 1, verdict.to_string()))
            .collect();
        let mut found_sorted = found.clone();
        found_sorted.sort();
        let mut expected_sorted = expected.clone();
        expected_sorted.sort();
        assert_eq!(
            found_sorted, expected_sorted,
            "(e): the differences and their verdicts"
        );
        origin_agrees_with_read(&snapshot, base, base + sample.size, "(e) synthetic");
        with_tally(|t| t.modules.insert("e", 1));
    }

    /// The synthetic module with its identity declared and only `.text`
    /// captured: the headers are `FileInferred`, the header page past
    /// `SizeOfHeaders` and each read-only section's page past its raw data
    /// `ZeroFill` — and (g) holds over them.
    fn uncaptured_headers_and_read_only_zero_fill_are_inferred_and_zero_fill() {
        let dir = run_dir("z");
        let (file, _) = synthetic();
        let path = dir.join("synthetic_z.dll");
        std::fs::write(&path, &file).unwrap();
        let base = Fixture::x64().image_base;
        let sample = sample(&path, base, &dir, "z");
        let part =
            part_of(&sample).identity(sample.image.time_date_stamp(), Some(SYNTH_SIZE), None);
        let snapshot = snapshot_of(
            ProcessArchitecture::X64,
            AddressWidth::Bits64,
            pieces_of(&sample, &[(0x1000, 0x2000)]),
            vec![part],
            None,
        );
        let headers = u64::from(sample.image.size_of_headers());
        let wrong: Vec<String> = [
            (0x10, Origin::FileInferred),
            (headers, Origin::ZeroFill),
            (0x2010, Origin::FileInferred),
            (0x2400, Origin::ZeroFill),
        ]
        .iter()
        .filter_map(|&(rva, want)| {
            let got = snapshot.origin_at(base + rva).origin;
            (got != want).then(|| format!("RVA {rva:#x}: {got:?}, expected {want:?}"))
        })
        .collect();
        if !wrong.is_empty() {
            with_tally(|t| t.failures.push(format!("(z): {}", wrong.join("; "))));
        }
        origin_agrees_with_read(&snapshot, base, base + sample.size, "(z) synthetic");
        with_tally(|t| t.modules.insert("z", 1));
    }

    /// The minidump producer: a dump this test writes byte by byte, listing
    /// the System32 samples with their header page and one code page
    /// captured. `of_minidump` answers what `from_parts` answers: `Captured`
    /// where the dump holds bytes, the file's origins elsewhere, and (g)
    /// holds.
    fn minidump_leg() {
        let dir = run_dir("m");
        let mut dump = super::synth_dump::Dump::default();
        let mut modules = Vec::new();
        for (sample, architecture, _) in samples(&dir, "m") {
            if architecture != ProcessArchitecture::X64 {
                continue;
            }
            let Some((code_rva, _)) =
                section_where(&sample.image, IMAGE_SCN_MEM_EXECUTE, IMAGE_SCN_MEM_EXECUTE)
            else {
                continue;
            };
            let rsds = rdex::read_pe_debug_directory(&sample.image)
                .ok()
                .and_then(|entries| {
                    entries.into_iter().find_map(|entry| match entry.payload {
                        rdex::DebugPayload::CodeView(info) => Some((info.guid, info.age)),
                        _ => None,
                    })
                });
            dump.modules.push(super::synth_dump::Module {
                path: sample.path.to_string_lossy().into_owned(),
                base: sample.base,
                size_of_image: sample.size as u32,
                time_date_stamp: sample.image.time_date_stamp(),
                rsds,
            });
            dump.memory
                .push((sample.base, sample.bytes[..0x1000].to_vec()));
            let code = code_rva as usize;
            dump.memory.push((
                sample.base + code_rva as u64,
                sample.bytes[code..code + 0x1000].to_vec(),
            ));
            modules.push((sample, code_rva));
        }
        let path = dump.write(&dir, "m.dmp");
        let loader = rdex::MinidumpLoader::load(&path).expect("the synthetic dump loads");
        let snapshot = loader.snapshot(&files()).expect("of_minidump");
        assert_eq!(
            snapshot.producer(),
            rdex::process_snapshot::SnapshotProducer::Minidump
        );
        for (sample, code_rva) in &modules {
            let label = format!("(m) {}", sample.name);
            let captured = snapshot.origin_at(sample.base + u64::from(*code_rva));
            let inferred = snapshot.origin_at(sample.base + u64::from(*code_rva) + 0x1000);
            if captured.origin != Origin::Captured
                || !matches!(
                    inferred.origin,
                    Origin::FileInferred
                        | Origin::FileInitial(_)
                        | Origin::ZeroFill
                        | Origin::Reserved
                )
            {
                with_tally(|t| {
                    t.failures.push(format!(
                        "{label}: the captured code page is {:?}, the page after it {:?}",
                        captured.origin, inferred.origin
                    ))
                });
            }
            origin_agrees_with_read(&snapshot, sample.base, sample.base + sample.size, &label);
        }
        with_tally(|t| t.modules.insert("m", modules.len()));
    }

    // -----------------------------------------------------------------------
    // Leg (f): producer edits
    // -----------------------------------------------------------------------

    /// The synthetic module as a dumper writes it out: `.idata2` (0x200
    /// bytes) appended at the original `SizeOfImage`, its section header
    /// added and `NumberOfSections` raised, `SizeOfImage` raised to cover it,
    /// `ImageBase` rewritten to the load base. Returns the edited header
    /// bytes, the edits, and the appendix.
    fn dumper_edits(bytes: &mut [u8], base: u64) -> (Vec<ProducerEdit>, Vec<u8>) {
        let e_lfanew = u32::from_le_bytes(bytes[0x3c..0x40].try_into().unwrap()) as usize;
        let optional = e_lfanew + 24;
        let count_at = e_lfanew + 6;
        let count = u16::from_le_bytes(bytes[count_at..count_at + 2].try_into().unwrap()) as usize;
        let optional_size =
            u16::from_le_bytes(bytes[e_lfanew + 20..e_lfanew + 22].try_into().unwrap()) as usize;
        let new_header = optional + optional_size + count * 40;
        bytes[count_at..count_at + 2].copy_from_slice(&((count + 1) as u16).to_le_bytes());
        bytes[optional + 56..optional + 60].copy_from_slice(&(SYNTH_SIZE + 0x1000).to_le_bytes());
        bytes[optional + 24..optional + 32].copy_from_slice(&base.to_le_bytes());
        let mut header = [0u8; 40];
        header[..7].copy_from_slice(b".idata2");
        header[8..12].copy_from_slice(&0x200u32.to_le_bytes());
        header[12..16].copy_from_slice(&SYNTH_SIZE.to_le_bytes());
        header[16..20].copy_from_slice(&0x200u32.to_le_bytes());
        header[36..40]
            .copy_from_slice(&(IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ).to_le_bytes());
        bytes[new_header..new_header + 40].copy_from_slice(&header);
        let edits = vec![
            ProducerEdit::new(optional as u32 + 24, 8, ProducerEditKind::ImageBase),
            ProducerEdit::new(optional as u32 + 56, 4, ProducerEditKind::SizeOfImage),
            ProducerEdit::new(count_at as u32, 2, ProducerEditKind::AppendedSectionHeader),
            ProducerEdit::new(
                new_header as u32,
                40,
                ProducerEditKind::AppendedSectionHeader,
            ),
        ];
        (edits, vec![0x1D; 0x200])
    }

    fn f_a_producers_declared_edits_are_their_own_origin_and_keep_identity_and_layout() {
        let dir = run_dir("f");
        let (file, _) = synthetic();
        let path = dir.join("synthetic_f.dll");
        std::fs::write(&path, &file).unwrap();
        let base = Fixture::x64().image_base;
        let mut sample = sample(&path, base, &dir, "f");
        let (edits, appendix) = dumper_edits(&mut sample.bytes, base);
        std::fs::write(&sample.pieces, &sample.bytes).unwrap();
        let runs = committed(&sample.image);
        let mut part = part_of(&sample)
            .identity(sample.image.time_date_stamp(), Some(SYNTH_SIZE), None)
            .appendix(SYNTH_SIZE, PieceRef::bytes(appendix.clone()));
        for edit in &edits {
            part = part.edit(edit.clone());
        }
        let snapshot = snapshot_of(
            ProcessArchitecture::X64,
            AddressWidth::Bits64,
            pieces_of(&sample, &runs),
            vec![part],
            None,
        );
        snapshot
            .resolve_files(&rdex::cancel::ReadOptions::new())
            .unwrap();
        let module = snapshot.module_at(base).unwrap();
        assert_eq!(
            module.size,
            u64::from(SYNTH_SIZE),
            "the module's extent is the original SizeOfImage"
        );
        assert_eq!(
            module.producer_appendix(),
            Some((SYNTH_SIZE, &appendix[..]))
        );
        let size_field = base + u64::from(edits[1].rva);
        let span = snapshot.origin_at(size_field);
        assert_eq!(
            span.origin,
            Origin::ProducerEdit(ProducerEditKind::SizeOfImage)
        );
        let mut word = [0u8; 4];
        assert!(
            snapshot
                .memory(OriginSet::IMAGE)
                .read(size_field, &mut word)
                .is_ok()
        );
        assert_eq!(
            u32::from_le_bytes(word),
            SYNTH_SIZE + 0x1000,
            "IMAGE serves the edit as the producer wrote it"
        );
        assert!(
            snapshot
                .memory(OriginSet::IMAGE_STATIC)
                .read(size_field, &mut word)
                .is_err()
        );
        assert!(
            snapshot
                .memory(OriginSet::CURRENT)
                .read(size_field, &mut word)
                .is_err()
        );
        assert!(
            matches!(
                module.file_outcome_if_searched(),
                DiskImageOutcome::Found {
                    identity_checked: IdentityCheck::NoRsdsInDump,
                    ..
                }
            ),
            "identity holds through the declared original: {:?}",
            module.file_outcome_if_searched()
        );
        assert_eq!(
            module.layout_checked(),
            Some(LayoutCheck::AgainstCapturedHeaders)
        );
        assert_eq!(
            snapshot.origin_at(base + u64::from(SYNTH_SIZE)).origin,
            Origin::Unknown,
            "the appendix is outside the address space"
        );
        let differences = snapshot.differences_for_oracle(base);
        assert!(
            !differences.is_empty()
                && differences
                    .iter()
                    .all(|(_, _, verdict)| verdict.starts_with("explained: producer edit")),
            "the classifier explains the edits: {differences:?}"
        );
        origin_agrees_with_read(&snapshot, base, base + sample.size, "(f) declared");
        with_tally(|t| t.modules.insert("f", 1));
    }

    #[test]
    fn f_the_same_edits_undeclared_are_set_aside_or_undecidable_never_silently() {
        let dir = run_dir("f2");
        let (file, _) = synthetic();
        let path = dir.join("synthetic_f2.dll");
        std::fs::write(&path, &file).unwrap();
        let base = Fixture::x64().image_base;
        let mut sample = sample(&path, base, &dir, "f2");
        let (_, _) = dumper_edits(&mut sample.bytes, base);
        std::fs::write(&sample.pieces, &sample.bytes).unwrap();
        let runs = committed(&sample.image);
        // Identity declared with its original size, the edits not: the extra
        // section is a layout difference.
        let declared =
            part_of(&sample).identity(sample.image.time_date_stamp(), Some(SYNTH_SIZE), None);
        let snapshot = snapshot_of(
            ProcessArchitecture::X64,
            AddressWidth::Bits64,
            pieces_of(&sample, &runs),
            vec![declared],
            None,
        );
        snapshot
            .resolve_files(&rdex::cancel::ReadOptions::new())
            .unwrap();
        let outcome = snapshot
            .module_at(base)
            .unwrap()
            .file_outcome_if_searched()
            .clone();
        assert!(
            matches!(outcome, DiskImageOutcome::SetAsideByLayout { .. }),
            "{outcome:?}"
        );
        // The size edit declared, its original not, no RSDS on either side:
        // undecidable, refused by name.
        let undecided = part_of(&sample)
            .identity(sample.image.time_date_stamp(), None, None)
            .edit(ProducerEdit::new(0, 2, ProducerEditKind::SizeOfImage));
        let snapshot = snapshot_of(
            ProcessArchitecture::X64,
            AddressWidth::Bits64,
            pieces_of(&sample, &runs),
            vec![undecided],
            None,
        );
        snapshot
            .resolve_files(&rdex::cancel::ReadOptions::new())
            .unwrap();
        let outcome = snapshot
            .module_at(base)
            .unwrap()
            .file_outcome_if_searched()
            .clone();
        assert!(
            matches!(
                outcome,
                DiskImageOutcome::Refused(DiskImageRefusal::IdentityUndecidable {
                    edit: ProducerEditKind::SizeOfImage,
                    ..
                })
            ),
            "{outcome:?}"
        );
        let diagnostics = snapshot
            .module_diagnostics(base)
            .cloned()
            .unwrap_or_default();
        assert!(
            !diagnostics.is_empty(),
            "the refusal is named in the module's diagnostics"
        );
    }

    // -----------------------------------------------------------------------
    // D1: the old doors stop using a file whose section table differs
    // -----------------------------------------------------------------------

    /// A synthetic DLL on disk, and a dump listing it whose captured header
    /// page says `.rdata`'s characteristics are not the file's; `.data` (the
    /// cookie) and a stack are captured, and one thread's `rip` is in
    /// `.text`, which is not. Its `.pdata` (in the file only) describes the
    /// function at `rip`. Returns the dump, the module's base and the thread.
    pub(super) fn layout_fixture(dir: &Path) -> (PathBuf, u64, u32) {
        use super::pe_fixture::{
            LOAD_CONFIG_64_THROUGH_GUARD_FLAGS, LoadConfig, build_exception_blob,
            build_load_config_blob,
        };
        let base = Fixture::x64().image_base;
        let mut config = build_load_config_blob(
            true,
            &LoadConfig {
                size: LOAD_CONFIG_64_THROUGH_GUARD_FLAGS,
                security_cookie: base + 0x3010,
                se_handler_table: (0, 0),
                guard_cf_check_function_pointer: 0,
                guard_cf_function_table: (0, 0),
                guard_flags: 0,
            },
        );
        config.resize(0x204, 0);
        config[0x200..0x204].copy_from_slice(&[1, 0, 0, 0]);
        let file = Fixture::x64()
            .section(Section::text(vec![0xC3; 0x100]))
            .load_config(&config)
            .section(Section::data(vec![0x44; 0x200]))
            .exception_directory(0x4000, &build_exception_blob(&[(0x1000, 0x1010, 0x2200)]))
            .build();
        let path = dir.join("layout_fixture.dll");
        std::fs::write(&path, &file).unwrap();
        let image = PeImage::load_at(&file, base).unwrap();
        let bytes = image.image().get(0..0x5000).unwrap().into_owned();
        let mut header = bytes[..0x1000].to_vec();
        let e_lfanew = u32::from_le_bytes(header[0x3c..0x40].try_into().unwrap()) as usize;
        let optional_size =
            u16::from_le_bytes(header[e_lfanew + 20..e_lfanew + 22].try_into().unwrap()) as usize;
        let rdata_characteristics = e_lfanew + 24 + optional_size + 40 + 36;
        header[rdata_characteristics] ^= 0x40;
        let mut data = bytes[0x3000..0x4000].to_vec();
        data[0x10..0x18].copy_from_slice(&0x1122_3344_5566_7788u64.to_le_bytes());
        let stack = 0x7_0000u64;
        let thread = 0x1234;
        let dump = super::synth_dump::Dump {
            modules: vec![super::synth_dump::Module {
                path: path.to_string_lossy().into_owned(),
                base,
                size_of_image: 0x5000,
                time_date_stamp: image.time_date_stamp(),
                rsds: None,
            }],
            memory: vec![
                (base, header),
                (base + 0x3000, data),
                (stack, vec![0u8; 0x1000]),
            ],
            threads: Some(vec![super::synth_dump::Thread {
                id: thread,
                teb: 0,
                stack_start: stack,
                stack_len: 0x1000,
                context: super::synth_dump::context_x64(base + 0x1004, stack + 0x800),
            }]),
            ..Default::default()
        };
        (dump.write(dir, "layout_fixture.dmp"), base, thread)
    }

    /// D1 (call stacks): the walk does not unwind with the `.pdata` of a file
    /// whose section table differs from the captured one; it stops at the
    /// module with `PE0262` in its reason.
    #[test]
    fn d1_a_call_stack_does_not_unwind_with_a_file_set_aside_by_layout() {
        let dir = run_dir("d1-stack");
        let (dump, base, thread) = layout_fixture(&dir);
        let loader = rdex::MinidumpLoader::load(&dump).unwrap();
        let frames = loader.call_stack_of(thread, 16).unwrap();
        let last = frames.last().expect("a first frame");
        let stop = format!("{:?}", last.stop);
        assert!(
            frames.len() == 1 && stop.contains("TableUnreadable") && stop.contains("PE0262"),
            "the walk used the file's .pdata, or stopped without naming the layout check: {} frames, stop {stop}; module base {base:#x}",
            frames.len()
        );
    }

    /// D1 (the census): a module whose file is set aside by layout is named
    /// by a `PE0262` refusal, and its types are not recovered from the file.
    #[test]
    fn d1_the_census_names_a_module_whose_file_is_set_aside_by_layout() {
        let dir = run_dir("d1-census");
        let (dump, base, _) = layout_fixture(&dir);
        let loader = rdex::MinidumpLoader::load(&dump).unwrap();
        let heaps =
            rdex::dump_heap::walk_dump_heaps(&loader, &rdex::dump_heap::HeapWalkOptions::new())
                .expect("no cancel");
        let census =
            rdex::objects::census_of_dump(&loader, &heaps, &rdex::objects::CensusOptions::new())
                .expect("no cancel");
        assert!(
            census.refusals.iter().any(|r| r.code == "PE0262"),
            "no PE0262 for the module at {base:#x}: {:#?}",
            census.refusals
        );
    }

    // -----------------------------------------------------------------------
    // VectRE's amendments 1 and 3
    // -----------------------------------------------------------------------

    /// Amendment 1: a module whose header entry point is 0 keeps the loader's.
    #[test]
    fn the_loader_entry_point_is_kept_and_never_replaced_by_the_headers() {
        let (file, _) = synthetic();
        assert_eq!(
            PeImage::load(&file).unwrap().entry_point_rva().unwrap_or(0),
            0,
            "premise: no header entry"
        );
        let part = ModulePart::new(0x1_4000_0000, u64::from(SYNTH_SIZE), "x.dll")
            .entry_point(0x1_4000_1234);
        let snapshot = ProcessSnapshot::from_parts(
            SnapshotParts::new(ProcessArchitecture::X64, AddressWidth::Bits64).module(part),
        )
        .unwrap();
        assert_eq!(snapshot.modules()[0].entry_point, Some(0x1_4000_1234));
    }

    /// Amendment 3: a base-relocation site in `.rdata` of a rebased module is
    /// served under `IMAGE_STATIC` as the file's value plus the delta, its
    /// origin `FileInferred`.
    #[test]
    fn a_relocated_pointer_in_rdata_is_inferred_and_served_rebased() {
        let dir = run_dir("reloc");
        let preferred = Fixture::x64().image_base;
        let pointer = preferred + 0x1000;
        let mut rdata = vec![0u8; 0x200];
        rdata[0x40..0x48].copy_from_slice(&pointer.to_le_bytes());
        let file = Fixture::x64()
            .section(Section::text(vec![0xC3; 0x100]))
            .section(Section::rdata(rdata))
            .reloc_block(0x2000, &[(10, 0x40)])
            .build();
        let path = dir.join("reloc.dll");
        std::fs::write(&path, &file).unwrap();
        let base = 0x7ff5_0000_0000u64;
        let sample = sample(&path, base, &dir, "reloc");
        // Only the header page captured.
        let snapshot = snapshot_of(
            ProcessArchitecture::X64,
            AddressWidth::Bits64,
            pieces_of(&sample, &[(0, 0x1000)]),
            vec![part_of(&sample)],
            None,
        );
        let site = base + 0x2040;
        assert_eq!(snapshot.origin_at(site).origin, Origin::FileInferred);
        let mut word = [0u8; 8];
        snapshot
            .memory(OriginSet::IMAGE_STATIC)
            .read(site, &mut word)
            .unwrap();
        assert_eq!(u64::from_le_bytes(word), pointer - preferred + base);
    }

    // -----------------------------------------------------------------------
    // Leg (g)'s floors and caps, after the legs
    // -----------------------------------------------------------------------

    /// Runs the legs in order on one thread, then holds leg (g)'s floors.
    #[test]
    fn g_origin_and_read_agree_on_every_span_of_every_leg() {
        with_tally(|t| *t = Tally::default());
        a_everything_captured_reads_as_the_file_under_every_preset();
        b_and_c_an_uncaptured_page_is_served_by_the_sets_its_origin_belongs_to();
        d_a_captured_section_table_that_differs_sets_the_file_aside();
        e_a_captured_change_is_classified_by_the_origin_table();
        uncaptured_headers_and_read_only_zero_fill_are_inferred_and_zero_fill();
        minidump_leg();
        f_a_producers_declared_edits_are_their_own_origin_and_keep_identity_and_layout();
        with_tally(|t| {
            eprintln!(
                "snapshot parity: modules per leg {:?}; spans checked {}; spans per origin {:?}",
                t.modules, t.checked, t.spans
            );
            assert!(
                t.failures.is_empty(),
                "{} disagreements (cap 0):\n{}",
                t.failures.len(),
                t.failures.join("\n")
            );
            assert!(
                t.skipped.is_empty(),
                "{} modules skipped (cap 0):\n{}",
                t.skipped.len(),
                t.skipped.join("\n")
            );
            for (leg, floor) in [
                ("a", 5),
                ("bc", 5),
                ("d", 5),
                ("e", 1),
                ("f", 1),
                ("m", 4),
                ("z", 1),
            ] {
                let ran = t.modules.get(leg).copied().unwrap_or(0);
                assert!(
                    ran >= floor,
                    "leg ({leg}) ran on {ran} modules, the floor is {floor}"
                );
            }
            assert!(
                t.checked >= MIN_SPANS_CHECKED,
                "{} spans checked, floor {MIN_SPANS_CHECKED}",
                t.checked
            );
            for class in [
                "Captured",
                "FileInferred",
                "FileInitial(Writable)",
                "FileInitial(LoaderWritten)",
                "ZeroFill",
                "ProducerEdit",
                "Reserved",
                "NoFile",
                "NotCaptured",
                "Free",
            ] {
                assert!(
                    t.spans.get(class).copied().unwrap_or(0) >= 1,
                    "leg (g) checked no span of {class}: {:?}",
                    t.spans
                );
            }
        });
    }
}
