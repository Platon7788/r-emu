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

    /// Floors, measured at the first green (2026-10-16): modules per leg.
    const MIN_SYSTEM_MODULES: usize = 5;
    /// Spans leg (g) checks over all legs, at least: 930 at the first green
    /// and at fix round 1 (review B M2: the floor was 120, under a comment
    /// that said 137); the System32 files' section counts move with Windows
    /// updates, so the floor is held a little below.
    const MIN_SPANS_CHECKED: usize = 850;
    /// Modules on which each of legs (b) and (c)'s own checks ran: 5 each at
    /// fix round 1, every System32 and SysWOW64 sample.
    const SPECIFIC_FLOOR: usize = 5;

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
        /// Modules on which each leg-specific check ran (review B M3).
        specific: BTreeMap<&'static str, usize>,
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
        DiskImageOptions::searching().nt_symbol_path(false)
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
        let dir = crate::dump_fixture::dump_directory("snapshot-parity-").join(leg);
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
    /// ends no later than the span. Returns the spans, counted into leg (g)'s
    /// tally with every disagreement.
    fn origin_agrees_with_read(
        snapshot: &ProcessSnapshot,
        from: u64,
        to: u64,
        label: &str,
    ) -> Vec<rdex::origin::OriginSpan> {
        let (spans, failures) = check_spans(snapshot, from, to, label);
        with_tally(|t| {
            t.failures.extend(failures);
            for span in &spans {
                *t.spans.entry(class(span.origin)).or_default() += 1;
                t.checked += 1;
            }
        });
        spans
    }

    /// [`origin_agrees_with_read`]'s check alone, outside the tally: the
    /// spans, and every disagreement by name.
    fn check_spans(
        snapshot: &ProcessSnapshot,
        from: u64,
        to: u64,
        label: &str,
    ) -> (Vec<rdex::origin::OriginSpan>, Vec<String>) {
        let mut spans = Vec::new();
        let mut failures = Vec::new();
        let mut at = from;
        while at < to {
            let span = snapshot.origin_at(at);
            if span.start > at || span.end <= at {
                failures.push(format!(
                    "{label}: origin_at({at:#x}) answered [{:#x}, {:#x}), which does not hold it",
                    span.start, span.end
                ));
                return (spans, failures);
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
                    failures.push(format!(
                        "{label}: [{at:#x}, {end:#x}) is {:?}; {name} {} it, and the reads at its first byte, its last and over it gave {first}, {last}, {all}",
                        span.origin,
                        if accepted { "accepts" } else { "refuses" }
                    ));
                }
                if held != accepted || stretch_end > span.end {
                    failures.push(format!(
                        "{label}: [{at:#x}, {:#x}) is {:?}; {name}'s stretch_at answered {stretch:?}",
                        span.end, span.origin
                    ));
                }
            }
            spans.push(span);
            at = end;
        }
        (spans, failures)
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
                with_tally(|t| {
                    *t.specific
                        .entry("(b) a writable page served by IMAGE alone")
                        .or_default() += 1
                });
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
                with_tally(|t| {
                    *t.specific
                        .entry("(c) a code page served by IMAGE and IMAGE_STATIC")
                        .or_default() += 1
                });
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
        let loader = rdex::MinidumpLoader::load(&path)
            .map(|loader| {
                loader.with_disk_images(rdex::minidump_modules::DiskImageOptions::searching())
            })
            .expect("the synthetic dump loads");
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
        // Review A M6: the layout was checked, against the captured headers,
        // and that is what set the file aside.
        assert_eq!(
            snapshot.module_at(base).unwrap().layout_checked(),
            Some(LayoutCheck::AgainstCapturedHeaders)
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
        let loader = rdex::MinidumpLoader::load(&dump)
            .map(|loader| {
                loader.with_disk_images(rdex::minidump_modules::DiskImageOptions::searching())
            })
            .unwrap();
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
        let loader = rdex::MinidumpLoader::load(&dump)
            .map(|loader| {
                loader.with_disk_images(rdex::minidump_modules::DiskImageOptions::searching())
            })
            .unwrap();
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
        // Served under both sets the amendment names (review A M10).
        for set in [OriginSet::IMAGE_STATIC, OriginSet::IMAGE] {
            let mut word = [0u8; 8];
            snapshot.memory(set).read(site, &mut word).unwrap();
            assert_eq!(
                u64::from_le_bytes(word),
                pointer - preferred + base,
                "{set:?}"
            );
        }
    }

    // -----------------------------------------------------------------------
    // Fix round 1 (review 2a1 A I1, I2, I3, I8, I10, M2, M3, M4, M6, M7)
    // -----------------------------------------------------------------------

    /// What `from_parts` answers for `parts`: "accepted", or the refusal's
    /// `Debug` and `Display`.
    fn refusal(parts: SnapshotParts) -> String {
        match ProcessSnapshot::from_parts(parts) {
            Ok(_) => "accepted".to_string(),
            Err(refusal) => format!("{refusal:?} / {refusal}"),
        }
    }

    fn x64() -> SnapshotParts {
        SnapshotParts::new(ProcessArchitecture::X64, AddressWidth::Bits64)
    }

    /// Whether `diagnostics` holds a `PE0278` whose subject or message says
    /// every one of `words`.
    fn noted(diagnostics: &rdex::Diagnostics, words: &[&str]) -> bool {
        diagnostics.by_code("PE0278").iter().any(|finding| {
            let text = format!("{} {}", finding.subject, finding.message);
            words.iter().all(|word| text.contains(word))
        })
    }

    /// Review A I2, M3, M4: every whole-parts defect is refused by its own
    /// name — a module past `SizeOfImage`'s u32 (whose spans went backwards),
    /// an empty module, an empty stack, an edit outside its module, two
    /// overlapping edits, two overlapping memory-map rows, an architecture
    /// its width cannot hold, a declared PEB past the width, and pieces
    /// mapped past the snapshot's width.
    #[test]
    fn from_parts_refuses_every_inconsistent_part_by_its_own_name() {
        let module = |size: u64| ModulePart::new(0x1_0000_0000, size, "m.dll");
        let cases: Vec<(&str, SnapshotParts)> = vec![
            ("ModuleTooLarge", x64().module(module(1 << 33))),
            ("ModuleEmpty", x64().module(module(0))),
            (
                "StackEmpty",
                x64().thread(rdex::process_snapshot::ThreadPart::new(4).stack(0x5000, 0x5000)),
            ),
            (
                "EditOutsideModule",
                x64().module(module(0x2000).edit(ProducerEdit::new(
                    0x1ff0,
                    0x20,
                    ProducerEditKind::ImageBase,
                ))),
            ),
            (
                "EditsOverlap",
                x64().module(
                    module(0x2000)
                        .edit(ProducerEdit::new(0x40, 8, ProducerEditKind::ImageBase))
                        .edit(ProducerEdit::new(0x44, 4, ProducerEditKind::SizeOfImage)),
                ),
            ),
            (
                "RegionsOverlap",
                x64().regions(vec![
                    SnapshotRegion::new(0x1000, 0x2000, RegionState::Committed),
                    SnapshotRegion::new(0x2000, 0x1000, RegionState::Committed),
                ]),
            ),
            (
                "ArchitectureAndWidthDisagree",
                SnapshotParts::new(ProcessArchitecture::X86, AddressWidth::Bits64),
            ),
            (
                "DeclaredPebBeyondAddressWidth",
                SnapshotParts::new(ProcessArchitecture::X86, AddressWidth::Bits32)
                    .declared_environment_blocks(Some(1 << 32), None),
            ),
        ];
        let mut wrong = Vec::new();
        for (name, parts) in cases {
            let got = refusal(parts);
            if !got.contains(name) {
                wrong.push(format!("{name}: {got}"));
            }
        }
        let dir = run_dir("fr1-width");
        let file = dir.join("p.bin");
        std::fs::write(&file, vec![0u8; 0x1000]).unwrap();
        let memory = PieceMemory::map(
            vec![Piece::new(
                0x1_0000_0000,
                0x1000,
                &file,
                0,
                Permission::READ,
            )],
            AddressWidth::Bits64,
        )
        .unwrap();
        let got = refusal(
            SnapshotParts::new(ProcessArchitecture::X86, AddressWidth::Bits32).memory(memory),
        );
        if !got.contains("BeyondAddressWidth") {
            wrong.push(format!("pieces past the snapshot's width: {got}"));
        }
        assert!(
            wrong.is_empty(),
            "from_parts did not refuse by name:\n{}",
            wrong.join("\n")
        );
    }

    /// Review A I3: a declared PEB stands only where nothing proves either
    /// way. A proof (here `PebZero`: the captured TEB names itself and holds
    /// a zero PEB word) keeps its refusal and the declaration is a `PE0278`;
    /// where the declaration stands, it names no TEB (thread 0, address 0,
    /// documented on `TebProof::DeclaredByProducer`), never a listed thread's
    /// TEB that proved nothing.
    #[test]
    fn a_declared_peb_fills_only_what_nothing_proves_and_names_no_teb() {
        use rdex::process_snapshot::ThreadPart;
        use rdex::teb_worlds::{TebProof, TebRefusal};
        let declared = 0x7ff1_0000_0000u64;
        let dir = run_dir("fr1-peb");
        let teb = 0x7ff0_0000_0000u64;
        let mut page = vec![0u8; 0x1000];
        page[0x30..0x38].copy_from_slice(&teb.to_le_bytes());
        let file = dir.join("teb.bin");
        std::fs::write(&file, &page).unwrap();
        let memory = PieceMemory::map(
            vec![Piece::new(teb, 0x1000, &file, 0, Permission::READ)],
            AddressWidth::Bits64,
        )
        .unwrap();
        let snapshot = ProcessSnapshot::from_parts(
            x64()
                .memory(memory)
                .thread(ThreadPart::new(7).teb(teb))
                .declared_environment_blocks(None, Some(declared)),
        )
        .unwrap();
        let mut wrong = Vec::new();
        if !matches!(
            snapshot.environment_blocks().bits64,
            Err(TebRefusal::PebZero { .. })
        ) {
            wrong.push(format!(
                "a proof was overridden by the declaration: {:?}",
                snapshot.environment_blocks().bits64
            ));
        }
        if !noted(snapshot.diagnostics(), &["PEB", "declare"]) {
            wrong.push(format!(
                "no PE0278 names the declaration a proof refused: {}",
                snapshot.diagnostics()
            ));
        }
        for (what, parts) in [
            ("no threads", x64()),
            (
                "a thread whose TEB is not captured",
                x64().thread(ThreadPart::new(9).teb(0x7ff2_0000_0000)),
            ),
        ] {
            let snapshot = ProcessSnapshot::from_parts(
                parts.declared_environment_blocks(None, Some(declared)),
            )
            .unwrap();
            match &snapshot.environment_blocks().bits64 {
                Ok(peb)
                    if peb.address == declared
                        && peb.teb.proof == TebProof::DeclaredByProducer
                        && peb.teb.thread_id == 0
                        && peb.teb.address == 0 => {}
                other => wrong.push(format!("{what}: {other:?}")),
            }
            // Review 2a1 fix 1 N2: the sentinel is said in a coded note, not
            // only in the docs: a PE0278 Note names the declaration and that
            // `teb` names no TEB.
            let said = snapshot
                .diagnostics()
                .by_code("PE0278")
                .iter()
                .any(|finding| {
                    finding.severity == rdex::Severity::Note
                        && finding.message.contains("declare")
                        && finding.message.contains("no TEB")
                });
            if !said {
                wrong.push(format!(
                    "{what}: the declaration was taken and no PE0278 note says its `teb` names no TEB: {}",
                    snapshot.diagnostics()
                ));
            }
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }

    /// Review A I1: an edit the producer declared and did not capture is not
    /// served as the producer's: its bytes are the file's origin (or `NoFile`
    /// without a file), the edit that straddles a captured boundary splits
    /// there, a `PE0278` says the edit was declared and not captured, and
    /// origin and read agree over the whole module, with a file and without.
    #[test]
    fn an_uncaptured_edit_is_the_files_origin_and_a_straddling_one_splits() {
        let dir = run_dir("fr1-edits");
        let (file, _) = synthetic();
        let path = dir.join("synthetic_fr1.dll");
        std::fs::write(&path, &file).unwrap();
        let base = Fixture::x64().image_base;
        let mut sample = sample(&path, base, &dir, "fr1-edits");
        let (edits, _) = dumper_edits(&mut sample.bytes, base);
        std::fs::write(&sample.pieces, &sample.bytes).unwrap();
        let image_base = &edits[0];
        let size_of_image = &edits[1];
        // Captured: everything but the header page past the first half of
        // the ImageBase edit.
        let cut = u64::from(image_base.rva) + 4;
        let runs = without(&committed(&sample.image), cut, 0x1000);
        let mut wrong = Vec::new();
        for with_file in [true, false] {
            let mut part = if with_file {
                part_of(&sample)
            } else {
                ModulePart::new(sample.base, sample.size, "missing.dll")
                    .recorded_path(dir.join("missing.dll").to_string_lossy().into_owned())
            }
            .identity(sample.image.time_date_stamp(), Some(SYNTH_SIZE), None);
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
            let label = if with_file { "with a file" } else { "without" };
            let head = snapshot.origin_at(base + u64::from(image_base.rva));
            if head.origin != Origin::ProducerEdit(ProducerEditKind::ImageBase)
                || head.end != base + cut
            {
                wrong.push(format!(
                    "{label}: the captured half of the edit is {head:?}"
                ));
            }
            let uncaptured = if with_file {
                Origin::FileInferred
            } else {
                Origin::NoFile
            };
            for at in [cut, u64::from(size_of_image.rva)] {
                let span = snapshot.origin_at(base + at);
                if span.origin != uncaptured {
                    wrong.push(format!(
                        "{label}: the uncaptured edit byte at RVA {at:#x} is {:?}, expected {uncaptured:?}",
                        span.origin
                    ));
                }
            }
            let mut word = [0u8; 4];
            let read = snapshot
                .memory(OriginSet::IMAGE)
                .read(base + u64::from(size_of_image.rva), &mut word);
            match (with_file, read) {
                (true, Ok(())) if u32::from_le_bytes(word) == SYNTH_SIZE => {}
                (false, Err(_)) => {}
                (_, read) => wrong.push(format!(
                    "{label}: IMAGE read the uncaptured SizeOfImage edit as {read:?} {:#x}",
                    u32::from_le_bytes(word)
                )),
            }
            if !noted(snapshot.diagnostics(), &["not captured", "SizeOfImage"]) {
                wrong.push(format!(
                    "{label}: no PE0278 says the edit was declared and not captured: {}",
                    snapshot.diagnostics()
                ));
            }
            let (_, failures) = check_spans(&snapshot, base, base + sample.size, label);
            wrong.extend(failures);
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }

    /// Review A I8 (amendment 1, the minidump half): `of_minidump` reads each
    /// module's `EntryPoint` from the captured loader list, keeps it over a
    /// header entry of 0, and names by `PE0278` a module with no loader-list
    /// entry and one whose `EntryPoint` word is not captured.
    #[test]
    fn of_minidump_reads_the_loader_entry_point_and_names_each_module_without_one() {
        use super::synth_dump::{Dump, Module, Thread, context_x64};
        let dir = run_dir("fr1-entry");
        let (file, _) = synthetic();
        let exe = 0x1_4000_0000u64;
        let header = PeImage::load_at(&file, exe)
            .unwrap()
            .image()
            .get(0..0x1000)
            .unwrap()
            .into_owned();
        assert_eq!(
            PeImage::load(&file).unwrap().entry_point_rva().unwrap_or(0),
            0,
            "premise: no header entry"
        );
        let (dll1, dll2) = (0x7ff8_0000_0000u64, 0x7ff9_0000_0000u64);
        let (teb, peb, ldr) = (0x3000_0000u64, 0x3001_0000u64, 0x3002_0000u64);
        let (e1, e2) = (ldr + 0x100, ldr + 0x200);
        let head = ldr + 0x10;
        let entry_point = exe + 0x1234;
        let mut teb_page = vec![0u8; 0x1000];
        teb_page[0x30..0x38].copy_from_slice(&teb.to_le_bytes());
        teb_page[0x60..0x68].copy_from_slice(&peb.to_le_bytes());
        let mut peb_page = vec![0u8; 0x1000];
        peb_page[0x18..0x20].copy_from_slice(&ldr.to_le_bytes());
        let mut ldr_page = vec![0u8; 0x1000];
        let mut put = |at: u64, value: u64| {
            let o = (at - ldr) as usize;
            ldr_page[o..o + 8].copy_from_slice(&value.to_le_bytes());
        };
        put(head, e1);
        put(head + 8, e2);
        put(e1, e2);
        put(e1 + 8, head);
        put(e1 + 0x30, exe);
        put(e1 + 0x38, entry_point);
        put(e1 + 0x40, u64::from(SYNTH_SIZE));
        put(e2, head);
        put(e2 + 8, e1);
        put(e2 + 0x30, dll2);
        put(e2 + 0x40, 0x3000);
        let split = (e2 + 0x38 - ldr) as usize;
        let module = |path: &str, base: u64, size: u32| Module {
            path: dir.join(path).to_string_lossy().into_owned(),
            base,
            size_of_image: size,
            time_date_stamp: 1,
            rsds: None,
        };
        let dump = Dump {
            modules: vec![
                module("app.exe", exe, SYNTH_SIZE),
                module("one.dll", dll1, 0x3000),
                module("two.dll", dll2, 0x3000),
            ],
            memory: vec![
                (exe, header),
                (teb, teb_page),
                (peb, peb_page),
                (ldr, ldr_page[..split].to_vec()),
                (e2 + 0x40, ldr_page[split + 8..].to_vec()),
            ],
            threads: Some(vec![Thread {
                id: 0x10,
                teb,
                stack_start: 0,
                stack_len: 0,
                context: context_x64(exe + 0x1000, 0),
            }]),
            ..Default::default()
        };
        let path = dump.write(&dir, "entry.dmp");
        let loader = rdex::MinidumpLoader::load(&path)
            .map(|loader| {
                loader.with_disk_images(rdex::minidump_modules::DiskImageOptions::searching())
            })
            .unwrap();
        let snapshot = loader.snapshot(&files()).unwrap();
        let entry = |base: u64| snapshot.module_at(base).and_then(|m| m.entry_point);
        let mut wrong = Vec::new();
        if entry(exe) != Some(entry_point) {
            wrong.push(format!("the EXE's loader entry point: {:?}", entry(exe)));
        }
        for (base, name, why) in [
            (dll1, "one.dll", "no entry"),
            (dll2, "two.dll", "not captured"),
        ] {
            if entry(base).is_some() {
                wrong.push(format!("{name}: {:?}", entry(base)));
            }
            if !noted(snapshot.diagnostics(), &[name, why]) {
                wrong.push(format!(
                    "no PE0278 names {name} ({why}): {}",
                    snapshot.diagnostics()
                ));
            }
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }

    /// Review A M2: `of_minidump` holds a dump to what `from_parts` refuses,
    /// by `PE0278` notes (a dump is evidence, not a request, so it is
    /// answered, not refused): two modules overlapping, a module of an x86
    /// dump past 4 GiB, a thread id listed twice.
    #[test]
    fn of_minidump_names_overlapping_modules_modules_past_its_width_and_duplicate_threads() {
        use super::synth_dump::{Dump, Module, Thread, context_x64};
        let dir = run_dir("fr1-m2");
        let module = |path: &str, base: u64, size: u32| Module {
            path: dir.join(path).to_string_lossy().into_owned(),
            base,
            size_of_image: size,
            time_date_stamp: 1,
            rsds: None,
        };
        let thread = |id: u32| Thread {
            id,
            teb: 0,
            stack_start: 0,
            stack_len: 0,
            context: context_x64(0x1000, 0),
        };
        let dump = Dump {
            modules: vec![
                module("outer.dll", 0x1000_0000, 0x10_0000),
                module("inner.dll", 0x1004_0000, 0x1000),
            ],
            threads: Some(vec![thread(5), thread(5)]),
            ..Default::default()
        };
        let path = dump.write(&dir, "m2-64.dmp");
        let loader = rdex::MinidumpLoader::load(&path)
            .map(|loader| {
                loader.with_disk_images(rdex::minidump_modules::DiskImageOptions::searching())
            })
            .unwrap();
        let snapshot = loader.snapshot(&files()).unwrap();
        let mut wrong = Vec::new();
        if !noted(snapshot.diagnostics(), &["inner.dll", "overlap"]) {
            wrong.push(format!(
                "no note for the overlap: {}",
                snapshot.diagnostics()
            ));
        }
        if !noted(snapshot.diagnostics(), &["thread 5", "twice"]) {
            wrong.push(format!("no note for thread 5: {}", snapshot.diagnostics()));
        }
        let dump = Dump {
            x86: true,
            modules: vec![module("high.dll", 0x1_0000_0000, 0x1000)],
            ..Default::default()
        };
        let path = dump.write(&dir, "m2-32.dmp");
        let loader = rdex::MinidumpLoader::load(&path)
            .map(|loader| {
                loader.with_disk_images(rdex::minidump_modules::DiskImageOptions::searching())
            })
            .unwrap();
        let snapshot = loader.snapshot(&files()).unwrap();
        if !noted(snapshot.diagnostics(), &["high.dll", "address width"]) {
            wrong.push(format!(
                "no note for the module past 4 GiB: {}",
                snapshot.diagnostics()
            ));
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }

    /// Review A I10: a module whose file is found and whose loader-written
    /// ranges cannot be derived (here a DVRT of a version no one measured)
    /// serves nothing from the file, says why by `PE0278`, and `differences`
    /// answers its captured changes `undecided`, never `modified`: with no
    /// table, nothing tells a loader's write from a patch.
    #[test]
    fn a_file_whose_loader_ranges_cannot_be_derived_leaves_its_differences_undecided() {
        use super::pe_fixture::{
            LOAD_CONFIG_64_THROUGH_GUARD_FLAGS, LoadConfig, build_load_config_blob,
        };
        let dir = run_dir("fr1-undecided");
        let base = Fixture::x64().image_base;
        let mut config = build_load_config_blob(
            true,
            &LoadConfig {
                size: LOAD_CONFIG_64_THROUGH_GUARD_FLAGS,
                security_cookie: 0,
                se_handler_table: (0, 0),
                guard_cf_check_function_pointer: 0,
                guard_cf_function_table: (0, 0),
                guard_flags: 0,
            },
        );
        config.resize(0x200, 0);
        config[0..4].copy_from_slice(&0x100u32.to_le_bytes());
        // DynamicValueRelocTableOffset 0x180 into section 2 (.rdata), whose
        // DVRT says version 2.
        config[0xE0..0xE4].copy_from_slice(&0x180u32.to_le_bytes());
        config[0xE4..0xE6].copy_from_slice(&2u16.to_le_bytes());
        config[0x180..0x184].copy_from_slice(&2u32.to_le_bytes());
        let file = Fixture::x64()
            .section(Section::text(vec![0xC3; 0x100]))
            .section(Section::rdata(config))
            .directory(10, 0x2000, 0x100)
            .build();
        let path = dir.join("dvrt2.dll");
        std::fs::write(&path, &file).unwrap();
        let mut sample = sample(&path, base, &dir, "dvrt2");
        sample.bytes[0x1010] ^= 0xff;
        std::fs::write(&sample.pieces, &sample.bytes).unwrap();
        let snapshot = snapshot_of(
            ProcessArchitecture::X64,
            AddressWidth::Bits64,
            pieces_of(&sample, &[(0, 0x2000)]),
            vec![part_of(&sample)],
            None,
        );
        let differences = snapshot.differences_for_oracle(base);
        let mut wrong = Vec::new();
        if differences != vec![(0x1010, 1, "undecided".to_string())] {
            wrong.push(format!("differences: {differences:?}"));
        }
        if snapshot.origin_at(base + 0x2010).origin != Origin::NoFile {
            wrong.push(format!(
                "the uncaptured .rdata is {:?}",
                snapshot.origin_at(base + 0x2010).origin
            ));
        }
        let module = snapshot
            .module_diagnostics(base)
            .cloned()
            .unwrap_or_default();
        if !noted(&module, &["cannot be derived"]) {
            wrong.push(format!("no PE0278 in the module's diagnostics: {module}"));
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }

    /// Review B I3, root cause of ORC-1a's x86 leg comparing almost nothing:
    /// a 32-bit writer records a WoW64 process's modules under `System32`
    /// (the path the process saw through the file-system redirector), and
    /// the search, opened from a 64-bit process, found the 64-bit file there
    /// and refused it by identity. The snapshot of a 32-bit dump looks under
    /// `SysWOW64` first, as the process's loader did; identity still decides.
    /// The old door (`memory_with_disk_images`) was pinned to its old answer
    /// until x86-parity B.1, which made it redirect the same way.
    #[test]
    fn a_32_bit_dumps_system32_path_is_searched_where_the_redirector_sent_it() {
        use super::synth_dump::{Dump, Module};
        let dir = run_dir("fr1-wow64");
        let wow64 = Path::new(r"C:\Windows\SysWOW64\kernel32.dll");
        let file = std::fs::read(wow64)
            .unwrap_or_else(|e| panic!("{}: {e}; the parity oracle needs it", wow64.display()));
        let image = PeImage::load(&file).unwrap();
        let rsds = rdex::read_pe_debug_directory(&image)
            .ok()
            .and_then(|entries| {
                entries.into_iter().find_map(|entry| match entry.payload {
                    rdex::DebugPayload::CodeView(info) => Some((info.guid, info.age)),
                    _ => None,
                })
            });
        let base = 0x6000_0000u64;
        let dump = Dump {
            x86: true,
            modules: vec![Module {
                path: r"C:\Windows\System32\kernel32.dll".to_string(),
                base,
                size_of_image: image.size_of_image() as u32,
                time_date_stamp: image.time_date_stamp(),
                rsds,
            }],
            ..Default::default()
        };
        let path = dump.write(&dir, "wow64-system32.dmp");
        let loader = rdex::MinidumpLoader::load(&path)
            .map(|loader| {
                loader.with_disk_images(rdex::minidump_modules::DiskImageOptions::searching())
            })
            .unwrap();
        let snapshot = loader.snapshot(&files()).unwrap();
        snapshot
            .resolve_files(&rdex::cancel::ReadOptions::new())
            .unwrap();
        let outcome = snapshot
            .module_at(base)
            .unwrap()
            .file_outcome_if_searched()
            .clone();
        match &outcome {
            DiskImageOutcome::Found { path, .. }
                if path
                    .to_string_lossy()
                    .to_ascii_lowercase()
                    .contains("syswow64") => {}
            other => panic!("the snapshot's search: {other:?}"),
        }
        // Since x86-parity B.1 the old door searches the same place: an x86
        // dump's call-stack walk reads a normal dump's code from disk, and a
        // `System32` path that missed made every system DLL's code
        // unreadable. Both doors now find the SysWOW64 file.
        #[expect(
            deprecated,
            reason = "the old door is compared with the new one: both redirect"
        )]
        let old = loader.memory_with_disk_images();
        let mut byte = [0u8; 1];
        let _ = old.read(base + 0x1000, &mut byte);
        let old_outcome = old.disk_image_outcome(base).cloned();
        match &old_outcome {
            Some(DiskImageOutcome::Found { path, .. })
                if path
                    .to_string_lossy()
                    .to_ascii_lowercase()
                    .contains("syswow64") => {}
            other => panic!("the old door's search: {other:?}"),
        }
    }

    /// Review A M7: a module with no identity at all (none declared, headers
    /// not captured) is not searched, and its outcome says so rather than
    /// "no file was at any place the search looked" over an empty list.
    #[test]
    fn a_module_with_no_identity_is_answered_as_such_not_as_an_empty_search() {
        let snapshot = ProcessSnapshot::from_parts(x64().module(ModulePart::new(
            0x1_0000_0000,
            0x2000,
            "m.dll",
        )))
        .unwrap();
        snapshot
            .resolve_files(&rdex::cancel::ReadOptions::new())
            .unwrap();
        let outcome = snapshot
            .module_at(0x1_0000_0000)
            .unwrap()
            .file_outcome_if_searched();
        assert!(format!("{outcome:?}").contains("NoIdentity"), "{outcome:?}");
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
                "snapshot parity: modules per leg {:?}; spans checked {}; spans per origin {:?}; leg-specific checks {:?}",
                t.modules, t.checked, t.spans, t.specific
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
            // Review B M3: legs (b) and (c) run their own checks only where
            // the chosen page's origin is the plain class, so the modules
            // where each ran are counted and floored (every System32 sample
            // at fix round 1).
            for check in [
                "(b) a writable page served by IMAGE alone",
                "(c) a code page served by IMAGE and IMAGE_STATIC",
            ] {
                let ran = t.specific.get(check).copied().unwrap_or(0);
                assert!(
                    ran >= SPECIFIC_FLOOR,
                    "{check}: ran on {ran} modules, floor {SPECIFIC_FLOOR}: {:?}",
                    t.specific
                );
            }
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
