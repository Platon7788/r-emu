//! The old disk view, pinned before ARCH-AUDIT-2a1 touches anything around
//! it (brief step 1: "this pin is what makes 'exact' checkable").
//!
//! `MinidumpLoader::memory_with_disk_images` (deprecated by 2a1, kept exact
//! until VectRE migrates) must answer after the task exactly what it answered
//! before it. Two checks hold it there:
//!
//! 1. **The record.** Over synthetic dumps this test writes byte by byte
//!    (deterministic: modules of this host's own System32 and SysWOW64 DLLs at
//!    fixed bases, chosen pages captured, and the refusals the search can
//!    give), every listed module is walked by `stretch_at` from its base to
//!    its end. Per module the line says the stretches (`H` held, `A` absent,
//!    `Z` zero) as RVAs, the view's `disk_image_outcome`, and a SHA-256 of
//!    every held byte the view read. The lines are compared with
//!    `tests/old_disk_view.recorded`, written at the pin commit. **Re-blessing
//!    it is forbidden in task 2a1.** The record's head names the SHA-256 of
//!    each host file it used, so a Windows update shows as a changed host
//!    file, not as a changed view.
//! 2. **The frozen rule.** The same walk over the synthetic dumps **and over a
//!    `MiniDumpNormal` dump of this process** (whose bytes differ per run, so
//!    no record can hold them) is compared with the rule the view documents,
//!    restated here from public items only and not to be edited by task 2a1:
//!    a captured byte is the dump's; else, inside the listed module whose base
//!    is the highest at or below the address (the first listed of a base),
//!    when the module's file was found, the headers and every section
//!    without `IMAGE_SCN_MEM_WRITE`, minus the IAT directory, are the file's;
//!    everything else is absent.
//!
//! Gate: `RDEX_REQUIRE_OLD_DISK_VIEW_PIN=1` turns the skip on a host that is
//! not Windows x86-64 into a failure; `cargo xtask gate` sets it.
//!
//! Floors: dumps and modules compared, at least what the pin commit measured.
//! Zero-cap: modules that could not be walked (a stretch `Unknown`, a read of
//! a held stretch failing) — each named.
//!
//! The deprecation of `memory_with_disk_images` comes later in the task; this
//! file then carries `#[expect(deprecated)]` at its calls, and nothing else
//! changes.

#[path = "dump_fixture/mod.rs"]
mod dump_fixture;
#[path = "shared_tmp/mod.rs"]
mod shared_tmp;
#[path = "synth_dump/mod.rs"]
mod synth_dump;

/// The strict-mode variable. `cargo xtask gate` sets it.
const REQUIRE_OLD_DISK_VIEW_PIN: &str = "RDEX_REQUIRE_OLD_DISK_VIEW_PIN";

#[test]
fn the_old_disk_view_pin_needs_a_windows_x86_64_host() {
    if dump_fixture::skip_unless_windows_x64(REQUIRE_OLD_DISK_VIEW_PIN) {
        return;
    }
    #[cfg(all(windows, target_arch = "x86_64"))]
    let () = pin::COMPILED;
}

#[cfg(all(windows, target_arch = "x86_64"))]
mod pin {
    pub(super) const COMPILED: () = ();

    use super::dump_fixture::{self, MINIDUMP_NORMAL, write_dump};
    use super::shared_tmp;
    use super::synth_dump::{self, Dump, Info, Module, pattern};
    use rdex::minidump_loader::MinidumpLoader;
    use rdex::{
        DebugPayload, DiskImageOptions, DiskImageOutcome, DiskImageRefusal, DumpWithDiskImages,
        MinidumpMemory, ModuleInfo, PeImage, read_pe_debug_directory,
    };
    use remu64::memory::{MemoryTrait, Stretch};
    use sha2::{Digest, Sha256};
    use std::path::{Path, PathBuf};

    /// The record, beside this file.
    const RECORD: &str = "tests/old_disk_view.recorded";
    /// Write the record instead of comparing with it. For the pin commit
    /// only: task 2a1 forbids re-blessing. After 2a1 merges, a difference
    /// whose first line is a `host-file` line (a Windows update replaced one
    /// of the nine host DLLs the record hashes, as `cancel_asks.expected`
    /// met in `02c7594f`) may be re-blessed, with that line in the commit
    /// message; any other difference is the old view moving, which the
    /// deprecation promised it would not (review 2a1 B M8: the note lives
    /// here, because the record must stay byte-identical inside 2a1).
    const BLESS: &str = "RDEX_OLD_DISK_VIEW_BLESS";

    /// Floors, measured at the pin commit (see the record's head).
    const MIN_RECORDED_DUMPS: usize = 3;
    const MIN_RECORDED_MODULES: usize = 17;
    /// The pin's runs listed 12 and 13 modules (whether a DLL the writer's
    /// helper loads is in this process yet varies); the floor is below both.
    const MIN_LIVE_MODULES: usize = 10;

    const IMAGE_SCN_MEM_WRITE: u32 = 0x8000_0000;
    const IAT_DIRECTORY: usize = 12;

    /// A host DLL a synthetic dump lists: its path, its bytes' SHA-256, and
    /// the identity and layout the module list and the captured pages need.
    struct HostFile {
        path: String,
        sha256: String,
        stamp: u32,
        size: u32,
        rsds: Option<([u8; 16], u32)>,
        image: PeImage,
    }

    fn host_file(path: &str) -> HostFile {
        let bytes = std::fs::read(path).unwrap_or_else(|error| panic!("reading {path}: {error}"));
        let image =
            PeImage::load(&bytes).unwrap_or_else(|error| panic!("{path} must load: {error:#}"));
        let rsds = read_pe_debug_directory(&image).ok().and_then(|entries| {
            entries.into_iter().find_map(|entry| match entry.payload {
                DebugPayload::CodeView(info) => Some((info.guid, info.age)),
                _ => None,
            })
        });
        HostFile {
            path: path.to_string(),
            sha256: hex(&Sha256::digest(&bytes)),
            stamp: image.time_date_stamp(),
            size: image.size_of_image() as u32,
            rsds,
            image,
        }
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn module_of(file: &HostFile, base: u64) -> Module {
        Module {
            path: file.path.clone(),
            base,
            size_of_image: file.size,
            time_date_stamp: file.stamp,
            rsds: file.rsds,
        }
    }

    /// The first section with `characteristics & mask == want`, as
    /// `(rva, mapped_size)`.
    fn section(file: &HostFile, mask: u32, want: u32) -> (u32, u32) {
        file.image
            .sections()
            .iter()
            .find(|s| s.characteristics & mask == want && s.mapped_size >= 0x2000)
            .map(|s| (s.rva, s.mapped_size))
            .unwrap_or_else(|| panic!("{} has no section with {mask:#x} = {want:#x}", file.path))
    }

    const CODE: u32 = 0x2000_0000;

    /// The synthetic dumps: name and description.
    fn synthetic_dumps(files: &mut Vec<HostFile>) -> Vec<(&'static str, Dump)> {
        let system32 = [
            r"C:\Windows\System32\ntdll.dll",
            r"C:\Windows\System32\kernel32.dll",
            r"C:\Windows\System32\KernelBase.dll",
            r"C:\Windows\System32\user32.dll",
            r"C:\Windows\System32\ucrtbase.dll",
            r"C:\Windows\System32\combase.dll",
        ];
        let first = files.len();
        files.extend(system32.iter().map(|path| host_file(path)));
        let x64 = &files[first..];
        let base_of = |i: usize| 0x7ff7_0000_0000u64 + (i as u64) * 0x0100_0000;

        // Dump A: six modules, each with a different capture.
        let mut memory = Vec::new();
        for (i, file) in x64.iter().enumerate() {
            let base = base_of(i);
            let tag = (i as u64 + 1) * 16;
            match i {
                0 => {}
                1 => memory.push((base, pattern(tag, 0x1000))),
                2 => {
                    let (rva, size) = section(file, CODE, CODE);
                    let at = u64::from(rva + ((size / 2) & !0xfff));
                    memory.push((base + at, pattern(tag, 0x1000)));
                }
                3 => {
                    let (rva, _) = file
                        .image
                        .data_directory(IAT_DIRECTORY)
                        .filter(|&(_, size)| size != 0)
                        .expect("user32 has an IAT");
                    memory.push((base + u64::from(rva & !0xfff), pattern(tag, 0x1000)));
                }
                4 => {
                    let (rva, _) = section(file, IMAGE_SCN_MEM_WRITE, IMAGE_SCN_MEM_WRITE);
                    memory.push((base + u64::from(rva), pattern(tag, 0x1000)));
                }
                _ => {
                    let (rva, _) = section(file, CODE, CODE);
                    memory.push((base + u64::from(rva) + 0x1234, pattern(tag, 0x100)));
                    memory.push((base + 0x3f0, pattern(tag + 1, 0x20)));
                }
            }
        }
        let a = Dump {
            modules: x64
                .iter()
                .enumerate()
                .map(|(i, file)| module_of(file, base_of(i)))
                .collect(),
            memory,
            ..Dump::default()
        };

        // Dump B: what the search refuses or passes over, and one base
        // listed twice (the first listed is the one searched).
        let ntdll = &x64[0];
        let kernel32 = &x64[1];
        let mut wrong_stamp = module_of(kernel32, 0x7ff8_0000_0000);
        wrong_stamp.time_date_stamp ^= 1;
        let mut wrong_rsds = module_of(kernel32, 0x7ff8_1000_0000);
        if let Some((guid, _)) = wrong_rsds.rsds.as_mut() {
            guid[0] ^= 0xff;
        }
        let mut unc = module_of(kernel32, 0x7ff8_2000_0000);
        unc.path = r"\\rdex-no-such-host\share\kernel32.dll".to_string();
        let mut relative = module_of(kernel32, 0x7ff8_3000_0000);
        relative.path = "kernel32.dll".to_string();
        let mut missing = module_of(kernel32, 0x7ff8_4000_0000);
        missing.path = r"C:\rdex-old-disk-view-pin-no-such-directory\kernel32.dll".to_string();
        let mut no_rsds = module_of(ntdll, 0x7ff8_5000_0000);
        no_rsds.rsds = None;
        let first_of_base = module_of(ntdll, 0x7ff8_6000_0000);
        let second_of_base = module_of(kernel32, 0x7ff8_6000_0000);
        let b = Dump {
            modules: vec![
                wrong_stamp,
                wrong_rsds,
                unc,
                relative,
                missing,
                no_rsds,
                first_of_base,
                second_of_base,
            ],
            memory: vec![
                (0x7ff8_0000_0000, pattern(201, 0x1000)),
                (0x7ff8_6000_1000, pattern(202, 0x800)),
            ],
            info: Some(vec![Info {
                base: 0x7ff8_0000_0000,
                allocation_base: 0x7ff8_0000_0000,
                allocation_protect: 0x80,
                size: 0x1000,
                state: synth_dump::MEM_COMMIT,
                protect: 0x02,
                kind: synth_dump::MEM_IMAGE,
            }]),
            ..Dump::default()
        };

        // Dump C: a 32-bit dump of SysWOW64's modules.
        let syswow64 = [
            r"C:\Windows\SysWOW64\ntdll.dll",
            r"C:\Windows\SysWOW64\kernel32.dll",
            r"C:\Windows\SysWOW64\KernelBase.dll",
        ];
        let first = files.len();
        files.extend(syswow64.iter().map(|path| host_file(path)));
        let x86 = &files[first..];
        let base32 = |i: usize| 0x7000_0000u64 + (i as u64) * 0x0100_0000;
        let c = Dump {
            x86: true,
            modules: x86
                .iter()
                .enumerate()
                .map(|(i, file)| module_of(file, base32(i)))
                .collect(),
            memory: vec![
                (base32(0), pattern(301, 0x1000)),
                (
                    base32(1) + u64::from(section(&x86[1], CODE, CODE).0) + 0x800,
                    pattern(302, 0x1800),
                ),
            ],
            ..Dump::default()
        };
        vec![("captures", a), ("refusals", b), ("wow64", c)]
    }

    /// One module's walk through the view: its stretches as RVAs, the hash
    /// of the held bytes, or why it could not be walked.
    struct Walk {
        spans: Vec<(char, u64, u64)>,
        sha256: String,
    }

    fn walk(view: &dyn MemoryTrait, base: u64, size: u64) -> Result<Walk, String> {
        let end = base.checked_add(size).ok_or("the module's end overflows")?;
        let mut spans: Vec<(char, u64, u64)> = Vec::new();
        let mut hasher = Sha256::new();
        let mut at = base;
        while at < end {
            let (kind, stop) = match view.stretch_at(at) {
                Stretch::Held { end } => ('H', end),
                Stretch::Absent { end } => ('A', end),
                Stretch::Zero { end } => ('Z', end),
                _ => return Err(format!("stretch_at({at:#x}) is Unknown")),
            };
            if stop <= at {
                return Err(format!(
                    "stretch_at({at:#x}) ends at {stop:#x}, not past it"
                ));
            }
            let stop = stop.min(end);
            if kind != 'A' {
                let mut chunk_at = at;
                let mut buffer = vec![0u8; 0x1_0000];
                while chunk_at < stop {
                    let len = (stop - chunk_at).min(buffer.len() as u64) as usize;
                    view.read(chunk_at, &mut buffer[..len]).map_err(|error| {
                        format!(
                            "reading the held stretch at {chunk_at:#x} ({len:#x} bytes): {error}"
                        )
                    })?;
                    hasher.update(&buffer[..len]);
                    chunk_at += len as u64;
                }
            }
            match spans.last_mut() {
                Some(last) if last.0 == kind && last.2 == at - base => last.2 = stop - base,
                _ => spans.push((kind, at - base, stop - base)),
            }
            at = stop;
        }
        Ok(Walk {
            spans,
            sha256: hex(&hasher.finalize()),
        })
    }

    /// The outcome as a line: everything but the paths a search under this
    /// host's `_NT_SYMBOL_PATH` probed, which are not the view's.
    fn outcome_line(outcome: Option<&DiskImageOutcome>) -> String {
        match outcome {
            None => "none".to_string(),
            Some(DiskImageOutcome::Found {
                path,
                identity_checked,
            }) => format!("Found({}, {identity_checked:?})", path.display()),
            Some(DiskImageOutcome::NoFileMatches { .. }) => "NoFileMatches".to_string(),
            Some(DiskImageOutcome::Refused(refusal)) => match refusal {
                DiskImageRefusal::IdentityMismatch { path, why } => {
                    format!("Refused(IdentityMismatch, {}, {why})", path.display())
                }
                DiskImageRefusal::RecordedPathRefused { shape, .. } => {
                    format!("Refused(RecordedPathRefused, {shape:?})")
                }
                other => format!("Refused({other:?})"),
            },
            Some(other) => format!("{other:?}"),
        }
    }

    #[expect(
        deprecated,
        reason = "the pin holds the deprecated old view to what it answered (task ARCH-AUDIT-2a1)"
    )]
    fn view_of<'l>(loader: &'l MinidumpLoader<'_>) -> DumpWithDiskImages<'l> {
        loader.memory_with_disk_images()
    }

    /// The frozen rule over one dump, from public items only: the listed
    /// modules sorted by base (the first listed of a base), each one's file
    /// from the loader's own search, and the captured ranges.
    /// A slot's file and the ranges of it the rule serves.
    type Served = Option<(PeImage, Vec<(u64, u64)>)>;

    struct FrozenRule<'l> {
        slots: Vec<(u64, u64)>,
        /// Per slot: the file and the ranges of it the rule serves.
        images: Vec<Served>,
        captured: Vec<(u64, u64)>,
        dump: MinidumpMemory<'l>,
    }

    impl<'l> FrozenRule<'l> {
        fn of(loader: &'l MinidumpLoader<'_>) -> Self {
            use minidump::Module as _;
            let mut listed: Vec<(u64, u64, String)> = Vec::new();
            for module in loader.get_modules() {
                let slot = (
                    module.base_address(),
                    module.size(),
                    module.code_file().to_string(),
                );
                if !listed.iter().any(|s| s.0 == slot.0) {
                    listed.push(slot);
                }
            }
            listed.sort_by_key(|s| s.0);
            let images = listed
                .iter()
                .map(|(base, size, path)| {
                    let info = ModuleInfo {
                        name: path.clone(),
                        base_address: *base,
                        size: *size,
                        path: Some(path.clone()),
                    };
                    let image = loader
                        .module_image_from_disk_with(&info, &DiskImageOptions::default())
                        .ok()
                        .and_then(|(image, _)| image)?;
                    let served = served_by(&image);
                    Some((image, served))
                })
                .collect();
            let mut captured = loader.captured_ranges();
            captured.sort_unstable();
            FrozenRule {
                slots: listed.iter().map(|s| (s.0, s.1)).collect(),
                images,
                captured,
                dump: MinidumpMemory::new(loader.get_dump()),
            }
        }

        /// The slot whose base is the highest at or below `addr`, when `addr`
        /// is below its end.
        fn slot_of(&self, addr: u64) -> Option<usize> {
            let j = self.slots.partition_point(|s| s.0 <= addr).checked_sub(1)?;
            let (base, size) = self.slots[j];
            base.checked_add(size).filter(|&end| addr < end).map(|_| j)
        }

        /// 'C' captured, 'F' the file, 'A' absent.
        fn at(&self, addr: u64) -> char {
            let i = self.captured.partition_point(|&(s, _)| s <= addr);
            if i > 0 && addr < self.captured[i - 1].1 {
                return 'C';
            }
            match self.slot_of(addr).and_then(|j| self.images[j].as_ref()) {
                Some((_, served)) if served.iter().any(|&(s, e)| s <= addr && addr < e) => 'F',
                _ => 'A',
            }
        }

        fn agrees(&self, base: u64, size: u64, walk: &Walk) -> Result<(), String> {
            let end = base + size;
            let mut cuts = vec![base, end];
            for &(s, e) in &self.captured {
                cuts.extend([s, e]);
            }
            for (j, &(s, size)) in self.slots.iter().enumerate() {
                cuts.extend([s, s.saturating_add(size)]);
                if let Some((_, served)) = &self.images[j] {
                    for &(s, e) in served {
                        cuts.extend([s, e]);
                    }
                }
            }
            cuts.retain(|&c| base <= c && c <= end);
            cuts.sort_unstable();
            cuts.dedup();
            let mut expected: Vec<(char, u64, u64)> = Vec::new();
            let mut hasher = Sha256::new();
            for pair in cuts.windows(2) {
                let (s, e) = (pair[0], pair[1]);
                let state = self.at(s);
                if state != 'A' {
                    let mut bytes = vec![0u8; (e - s) as usize];
                    if state == 'C' {
                        self.dump
                            .read(s, &mut bytes)
                            .map_err(|error| format!("the dump's own read at {s:#x}: {error}"))?;
                    } else {
                        let j = self.slot_of(s).expect("a file byte is in a slot");
                        let (image, _) = self.images[j].as_ref().expect("served by a file");
                        image
                            .as_memory()
                            .read(s, &mut bytes)
                            .map_err(|error| format!("the file's read at {s:#x}: {error}"))?;
                    }
                    hasher.update(&bytes);
                }
                let kind = if state == 'A' { 'A' } else { 'H' };
                match expected.last_mut() {
                    Some(last) if last.0 == kind && last.2 == s - base => last.2 = e - base,
                    _ => expected.push((kind, s - base, e - base)),
                }
            }
            if expected != walk.spans {
                return Err(format!(
                    "the view's stretches {} are not the frozen rule's {}",
                    spans_text(&walk.spans),
                    spans_text(&expected)
                ));
            }
            let rule_hash = hex(&hasher.finalize());
            if rule_hash != walk.sha256 {
                return Err(format!(
                    "the view's held bytes hash {} and the frozen rule's {rule_hash}",
                    walk.sha256
                ));
            }
            Ok(())
        }
    }

    /// What the frozen rule serves of a found file: its headers and every
    /// section without `IMAGE_SCN_MEM_WRITE`, minus the IAT directory, held
    /// to the image's length.
    fn served_by(image: &PeImage) -> Vec<(u64, u64)> {
        let at = image.base();
        let mut served = vec![(at, at + u64::from(image.size_of_headers()))];
        for s in image.sections() {
            if s.characteristics & IMAGE_SCN_MEM_WRITE == 0 {
                let start = at + u64::from(s.rva);
                served.push((start, start + u64::from(s.mapped_size)));
            }
        }
        if let Some((rva, len)) = image.data_directory(IAT_DIRECTORY).filter(|d| d.1 != 0) {
            let iat_start = at + u64::from(rva);
            let iat_end = iat_start + u64::from(len);
            served = served
                .into_iter()
                .flat_map(|(s, e)| {
                    let mut kept = Vec::new();
                    if s < iat_start.min(e) {
                        kept.push((s, iat_start.min(e)));
                    }
                    if iat_end.max(s) < e {
                        kept.push((iat_end.max(s), e));
                    }
                    kept
                })
                .collect();
        }
        let len = image.image().len() as u64;
        served
            .into_iter()
            .map(|(s, e)| (s, e.min(at + len)))
            .filter(|(s, e)| s < e)
            .collect()
    }

    fn spans_text(spans: &[(char, u64, u64)]) -> String {
        spans
            .iter()
            .map(|(k, s, e)| format!("{k}:{s:x}-{e:x}"))
            .collect::<Vec<_>>()
            .join(",")
    }

    /// Walks every listed module of `loader`; returns the lines, and pushes
    /// each module that could not be walked, or that the frozen rule
    /// disagrees with, onto `failures`.
    fn walk_dump(
        name: &str,
        loader: &MinidumpLoader<'_>,
        failures: &mut Vec<String>,
    ) -> Vec<String> {
        use minidump::Module as _;
        let view = view_of(loader);
        let rule = FrozenRule::of(loader);
        let mut lines = Vec::new();
        for (index, module) in loader.get_modules().iter().enumerate() {
            let (base, size) = (module.base_address(), module.size());
            let file = module
                .code_file()
                .rsplit(['\\', '/'])
                .next()
                .unwrap_or_default()
                .to_string();
            match walk(&view, base, size) {
                Ok(walked) => {
                    if let Err(why) = rule.agrees(base, size, &walked) {
                        failures.push(format!("{name} #{index} {file} at {base:#x}: {why}"));
                    }
                    lines.push(format!(
                        "{name} {index} {file} base={base:x} size={size:x} outcome={} spans={} sha256={}",
                        outcome_line(view.disk_image_outcome(base)),
                        spans_text(&walked.spans),
                        walked.sha256
                    ));
                }
                Err(why) => failures.push(format!(
                    "{name} #{index} {file} at {base:#x} could not be walked: {why}"
                )),
            }
        }
        lines
    }

    #[test]
    fn the_old_disk_view_answers_what_it_answered_at_the_pin_and_its_frozen_rule() {
        let dir = shared_tmp::process_directory("rdex-old-disk-view-pin-");
        let mut files = Vec::new();
        let dumps = synthetic_dumps(&mut files);
        let mut failures = Vec::new();
        let mut record = String::new();
        record
            .push_str("# The old disk view (MinidumpLoader::memory_with_disk_images), pinned by\n");
        record.push_str(
            "# tests/old_disk_view_pin.rs at task ARCH-AUDIT-2a1 step 1. Task 2a1 must keep\n",
        );
        record.push_str("# this file byte-identical; re-blessing it is forbidden in that task.\n");
        for file in &files {
            record.push_str(&format!("host-file {} sha256={}\n", file.path, file.sha256));
        }
        let mut modules = 0;
        for (name, dump) in &dumps {
            let path = dump.write(&dir, &format!("{name}.dmp"));
            let loader = MinidumpLoader::load(&path)
                .unwrap_or_else(|error| panic!("the synthetic dump {name} must load: {error:#}"));
            let lines = walk_dump(name, &loader, &mut failures);
            modules += lines.len();
            for line in lines {
                record.push_str(&line);
                record.push('\n');
            }
        }

        // The live leg: a MiniDumpNormal dump of this process, by the frozen
        // rule only.
        let live_dir = dump_fixture::dump_directory("rdex-old-disk-view-pin-");
        let live: PathBuf = live_dir.join("normal.dmp");
        write_dump(&live, MINIDUMP_NORMAL, Vec::new());
        let loader = MinidumpLoader::load(&live).expect("the normal dump of this process loads");
        let live_modules = walk_dump("live-normal", &loader, &mut failures).len();

        eprintln!(
            "old disk view pin: {} recorded dumps, {modules} recorded modules; live normal dump: {live_modules} modules",
            dumps.len()
        );
        assert!(
            failures.is_empty(),
            "{} modules could not be walked or disagree with the frozen rule (cap 0):\n{}",
            failures.len(),
            failures.join("\n")
        );
        assert!(
            dumps.len() >= MIN_RECORDED_DUMPS && modules >= MIN_RECORDED_MODULES,
            "floor: {} recorded dumps and {modules} modules, the pin measured {MIN_RECORDED_DUMPS} and {MIN_RECORDED_MODULES}",
            dumps.len()
        );
        assert!(
            live_modules >= MIN_LIVE_MODULES,
            "floor: the live normal dump listed {live_modules} modules, at least {MIN_LIVE_MODULES} expected"
        );

        let record_path = Path::new(env!("CARGO_MANIFEST_DIR")).join(RECORD);
        if std::env::var(BLESS).as_deref() == Ok("1") {
            std::fs::write(&record_path, &record).expect("writing the record");
            return;
        }
        let recorded = std::fs::read_to_string(&record_path)
            .unwrap_or_else(|error| panic!("{}: {error}", record_path.display()))
            .replace("\r\n", "\n");
        if recorded != record {
            let first = recorded
                .lines()
                .zip(record.lines())
                .find(|(a, b)| a != b)
                .map(|(a, b)| format!("recorded: {a}\nnow:      {b}"))
                .unwrap_or_else(|| {
                    format!(
                        "{} recorded lines, {} now",
                        recorded.lines().count(),
                        record.lines().count()
                    )
                });
            let host = if first.contains("host-file") {
                " A host-file line differs: this host's DLL changed (a Windows update), not the view."
            } else {
                ""
            };
            panic!(
                "the old disk view does not answer what it answered at the pin ({}).{host} First difference:\n{first}",
                record_path.display()
            );
        }
    }
}
