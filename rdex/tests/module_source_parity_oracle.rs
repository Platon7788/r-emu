//! The file door and the memory door of each ported reader held to each
//! other over the same bytes (task ARCH-AUDIT-3a): `pe_debug` and
//! `pe_exception`, over the committed coverage samples
//! (`remu64-coverage/samples/deep64.list` and `deep32.list`, both widths).
//!
//! # The three legs
//!
//! * **(a) Same bytes, same answer.** Each module is loaded with
//!   [`PeImage::load`] and mapped into an [`OwnedMemory`] at its base with
//!   [`PeImage::map_into`] — the header page and every section at its RVA, as
//!   the loader lays them out. The file door over the image, the memory door
//!   over the memory, and the file door over
//!   [`PeImage::from_mapped_memory`] of that memory must give identical
//!   answers, compared structurally (entries field for field; a refusal by
//!   its variant and its numbers, with only the text that names *which*
//!   image and the memory's own sentence blanked). There is no exception
//!   list. The data directory slots of both doors are compared too, all
//!   sixteen, by the one rule the readers use (present when the RVA and the
//!   size are both non-zero).
//! * **(b) A hole is never zeros.** One page under a directory a reader reads
//!   is unmapped: the page holding the debug directory's first entry, the
//!   page holding a payload (when one lies on a page of its own), and the
//!   page holding the middle of the `.pdata` table. The memory door, and the
//!   file door over `PeImage::from_mapped_memory` of that memory, must both
//!   refuse — the directory `Unreadable`, or the payload `NotRead` with the
//!   `Unreadable` refusal — and agree with each other. Neither may answer
//!   with the zeros a page it never saw would read as (defect D3).
//! * **Floors** on what was compared, so the oracle cannot pass having
//!   compared nothing: modules of each width, debug entries, `.pdata`
//!   entries, and holes of each kind.
//!
//! # Host requirements
//!
//! **Windows on x86-64**, for the sample DLLs. A path in a sample list that
//! is not marked `?` and is missing fails the test, as `cargo xtask
//! coverage` does. `RDEX_REQUIRE_MODULE_SOURCE_PARITY_ORACLE=1` turns the skip
//! on any other host into a failure, and `cargo xtask gate` sets it.

use std::sync::atomic::{AtomicUsize, Ordering};

/// How many tests here skipped for want of a Windows x86-64 host.
static ORACLE_SKIPPED: AtomicUsize = AtomicUsize::new(0);

fn host_can_run_the_oracle() -> bool {
    oracle_check(
        cfg!(all(windows, target_arch = "x86_64")),
        std::env::var("RDEX_REQUIRE_MODULE_SOURCE_PARITY_ORACLE").as_deref() == Ok("1"),
    )
}

/// The decision behind [`host_can_run_the_oracle`], taking both inputs as
/// arguments so the strict-mode panic can be exercised on a host that is
/// Windows.
fn oracle_check(host_is_windows_x86_64: bool, strict: bool) -> bool {
    if host_is_windows_x86_64 {
        return true;
    }
    ORACLE_SKIPPED.fetch_add(1, Ordering::Relaxed);
    if strict {
        panic!(
            "RDEX_REQUIRE_MODULE_SOURCE_PARITY_ORACLE=1 but this host is not Windows on x86-64: the file-door and memory-door comparisons over the sample DLLs did not run, so this test verified nothing"
        );
    }
    eprintln!(
        "skipping: this host is not Windows on x86-64, so it has none of the sample DLLs the file and memory doors of rdex's readers are compared over"
    );
    false
}

#[test]
fn strict_mode_panics_on_skip() {
    let before = ORACLE_SKIPPED.load(Ordering::Relaxed);
    let result = std::panic::catch_unwind(|| oracle_check(false, true));
    assert!(result.is_err(), "strict mode must panic on a skip");
    assert!(ORACLE_SKIPPED.load(Ordering::Relaxed) > before);
    assert!(oracle_check(true, true), "a capable host runs the oracle");
}

#[test]
fn the_file_and_memory_doors_agree_and_a_hole_is_never_zeros() {
    if !host_can_run_the_oracle() {
        return;
    }
    #[cfg(all(windows, target_arch = "x86_64"))]
    host::run();
}

#[cfg(all(windows, target_arch = "x86_64"))]
mod host {
    use std::path::{Path, PathBuf};

    use rdex::pe_debug::{
        DebugEntry, DebugPayload, PeDebugError, read_pe_debug_directory_from_memory_typed,
        read_pe_debug_directory_typed,
    };
    use rdex::pe_exception::{
        PeExceptionError, PeRuntimeFunction, read_pe_exception_directory_from_memory_typed,
        read_pe_exception_directory_typed,
    };
    use rdex::pe_image::{PeImage, mapped_data_directory};
    use remu64::memory::{MemoryTrait, OwnedMemory};

    /// `IMAGE_DIRECTORY_ENTRY_DEBUG`.
    const DEBUG: usize = 6;
    /// `IMAGE_DIRECTORY_ENTRY_EXCEPTION`.
    const EXCEPTION: usize = 3;
    const PAGE: u64 = 0x1000;

    // Measured 2026-10-12 on this host: 53 + 43 modules (the six optional
    // rustup and `target/release` entries of deep64.list absent), 384 debug
    // entries, 421,571 `.pdata` entries, 1,536 slots, and 96, 90 and 53
    // holes. Each floor sits a little under its measurement, so a Windows
    // update that moves a table does not fail the oracle and a sample that
    // stops loading does.
    const FLOOR_MODULES_64: usize = 50;
    const FLOOR_MODULES_32: usize = 40;
    const FLOOR_DEBUG_ENTRIES: usize = 350;
    const FLOOR_PDATA_ENTRIES: usize = 380_000;
    const FLOOR_SLOTS: usize = 1_500;
    const FLOOR_DIRECTORY_HOLES: usize = 90;
    const FLOOR_PAYLOAD_HOLES: usize = 80;
    const FLOOR_PDATA_HOLES: usize = 50;

    #[derive(Default, Debug)]
    struct Tally {
        modules_64: usize,
        modules_32: usize,
        debug_entries: usize,
        pdata_entries: usize,
        slots: usize,
        directory_holes: usize,
        payload_holes: usize,
        pdata_holes: usize,
    }

    /// The sample: every path of both coverage lists present on this host.
    fn sample() -> Vec<PathBuf> {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("rdex is one directory below the workspace root");
        let mut out = Vec::new();
        for list in ["deep64.list", "deep32.list"] {
            let path = root.join("remu64-coverage/samples").join(list);
            let text = std::fs::read_to_string(&path)
                .unwrap_or_else(|error| panic!("{}: {error}", path.display()));
            for line in text.lines().map(str::trim) {
                if line.is_empty() || line.starts_with('#') {
                    continue;
                }
                let (optional, entry) = match line.strip_prefix('?') {
                    Some(entry) => (true, entry),
                    None => (false, line),
                };
                let file = if Path::new(entry).is_absolute() {
                    PathBuf::from(entry)
                } else {
                    root.join(entry)
                };
                if !file.exists() {
                    assert!(
                        optional,
                        "{} is listed in {list} without `?` and is not on this host",
                        file.display()
                    );
                    continue;
                }
                out.push(file);
            }
        }
        out
    }

    /// A refusal with the text that names the image and the memory's own
    /// sentence blanked: everything else is compared.
    fn blank_debug(mut error: PeDebugError) -> PeDebugError {
        match &mut error {
            PeDebugError::Headers { reason, .. } => reason.clear(),
            PeDebugError::Unreadable { image, reason, .. } => {
                image.clear();
                reason.clear();
            }
            PeDebugError::NotWholeEntries { image, .. }
            | PeDebugError::TooManyEntries { image, .. }
            | PeDebugError::OverflowsRva { image, .. }
            | PeDebugError::OutsideImage { image, .. }
            | PeDebugError::PayloadAboveCeiling { image, .. }
            | PeDebugError::RvaAboveBase { image, .. } => image.clear(),
            other => panic!("a debug refusal this oracle does not normalise: {other:?}"),
        }
        error
    }

    fn debug_shape(
        answer: Result<Vec<DebugEntry>, PeDebugError>,
    ) -> Result<Vec<DebugEntry>, PeDebugError> {
        answer
            .map(|entries| {
                entries
                    .into_iter()
                    .map(|mut entry| {
                        if let DebugPayload::NotRead { refusal, .. } = &mut entry.payload {
                            *refusal = blank_debug(refusal.clone());
                        }
                        entry
                    })
                    .collect()
            })
            .map_err(blank_debug)
    }

    fn blank_exception(mut error: PeExceptionError) -> PeExceptionError {
        match &mut error {
            PeExceptionError::Headers { reason } | PeExceptionError::Unreadable { reason, .. } => {
                reason.clear()
            }
            PeExceptionError::OverflowsRva { image, .. }
            | PeExceptionError::OutsideImage { image, .. }
            | PeExceptionError::AboveCeiling { image, .. }
            | PeExceptionError::UnsupportedMachine { image, .. } => image.clear(),
            PeExceptionError::NotWholeEntries { .. }
            | PeExceptionError::RvaAboveBase { .. }
            | PeExceptionError::NotSorted { .. } => {}
            other => panic!("an exception refusal this oracle does not normalise: {other:?}"),
        }
        error
    }

    fn exception_shape(
        answer: Result<Vec<PeRuntimeFunction>, PeExceptionError>,
    ) -> Result<Vec<PeRuntimeFunction>, PeExceptionError> {
        answer.map_err(blank_exception)
    }

    /// The module's bytes as the loader lays them out, at its base.
    fn mapped(image: &PeImage) -> OwnedMemory {
        let mut memory = OwnedMemory::new();
        image
            .map_into(&mut memory)
            .expect("a loaded image maps into an empty memory");
        memory
    }

    /// `memory` with the page at `rva` of the module at `base` unmapped, the
    /// doors run over it, and the page put back.
    fn with_hole<T>(
        memory: &mut OwnedMemory,
        base: u64,
        rva: u64,
        run: impl FnOnce(&OwnedMemory) -> T,
    ) -> T {
        let address = base + (rva & !(PAGE - 1));
        let permissions = memory.permissions(address).expect("a mapped page");
        let mut bytes = vec![0u8; PAGE as usize];
        memory.read(address, &mut bytes).expect("a readable page");
        memory
            .unmap(address, PAGE as usize)
            .expect("one page unmaps");
        let answer = run(memory);
        memory
            .map(address, PAGE as usize, permissions)
            .expect("the page maps back");
        memory.write_code(address, &bytes).expect("and is restored");
        answer
    }

    fn page_of(rva: u64) -> u64 {
        rva & !(PAGE - 1)
    }

    pub fn run() {
        let mut tally = Tally::default();
        let mut failures: Vec<String> = Vec::new();
        for path in sample() {
            let name = path.display().to_string();
            let file = std::fs::read(&path).unwrap_or_else(|error| panic!("{name}: {error}"));
            let image = match PeImage::load(&file) {
                Ok(image) => image,
                Err(error) => panic!("{name}: a sample module does not load: {error:#}"),
            };
            compare_module(&name, &image, &mut tally, &mut failures);
        }
        eprintln!("module source parity: {tally:?}");
        assert!(
            failures.is_empty(),
            "{} disagreement(s) between the doors:\n{}",
            failures.len(),
            failures.join("\n")
        );
        let floors = [
            ("64-bit modules", tally.modules_64, FLOOR_MODULES_64),
            ("32-bit modules", tally.modules_32, FLOOR_MODULES_32),
            ("debug entries", tally.debug_entries, FLOOR_DEBUG_ENTRIES),
            (".pdata entries", tally.pdata_entries, FLOOR_PDATA_ENTRIES),
            ("directory slots", tally.slots, FLOOR_SLOTS),
            (
                "debug directory holes",
                tally.directory_holes,
                FLOOR_DIRECTORY_HOLES,
            ),
            (
                "debug payload holes",
                tally.payload_holes,
                FLOOR_PAYLOAD_HOLES,
            ),
            (".pdata holes", tally.pdata_holes, FLOOR_PDATA_HOLES),
        ];
        for (what, compared, floor) in floors {
            assert!(
                compared >= floor,
                "{what}: {compared} compared, below the floor of {floor}; the oracle compared too little to mean anything ({tally:?})"
            );
        }
    }

    fn compare_module(name: &str, image: &PeImage, tally: &mut Tally, failures: &mut Vec<String>) {
        let base = image.base();
        if image.is_64_bit() {
            tally.modules_64 += 1;
        } else {
            tally.modules_32 += 1;
        }
        let mut memory = mapped(image);

        // (a) The slots, all sixteen, by the readers' rule.
        for index in 0..16 {
            let file_slot = image.data_directory(index);
            let memory_slot = mapped_data_directory(&memory, base, index)
                .unwrap_or_else(|error| panic!("{name}: slot {index}: {error:#}"))
                .filter(|&(rva, size)| rva != 0 && size != 0);
            tally.slots += 1;
            if file_slot != memory_slot {
                failures.push(format!(
                    "{name}: data directory {index}: the file says {file_slot:?}, the memory {memory_slot:?}"
                ));
            }
        }

        // (a) The readers, three doors over the same bytes.
        let read_back = PeImage::from_mapped_memory(&memory, base)
            .unwrap_or_else(|error| panic!("{name}: read back: {error:#}"));
        let debug_file = debug_shape(read_pe_debug_directory_typed(image));
        let debug_memory = debug_shape(read_pe_debug_directory_from_memory_typed(&memory, base));
        let debug_read_back = debug_shape(read_pe_debug_directory_typed(&read_back));
        if debug_file != debug_memory || debug_file != debug_read_back {
            failures.push(format!(
                "{name}: debug directory: file {debug_file:?}\n  memory {debug_memory:?}\n  read back {debug_read_back:?}"
            ));
        }
        let exception_file = exception_shape(read_pe_exception_directory_typed(image));
        let exception_memory =
            exception_shape(read_pe_exception_directory_from_memory_typed(&memory, base));
        let exception_read_back = exception_shape(read_pe_exception_directory_typed(&read_back));
        if exception_file != exception_memory || exception_file != exception_read_back {
            failures.push(format!(
                "{name}: exception directory: file {:?}, memory {:?}, read back {:?} (lengths or refusals)",
                exception_file.as_ref().map(Vec::len),
                exception_memory.as_ref().map(Vec::len),
                exception_read_back.as_ref().map(Vec::len),
            ));
        }
        if let Ok(entries) = &debug_file {
            tally.debug_entries += entries.len();
        }
        if let Ok(entries) = &exception_file {
            tally.pdata_entries += entries.len();
        }

        // (b) A hole under the debug directory's first entry.
        if let (Some((directory_rva, directory_size)), Ok(entries)) =
            (image.data_directory(DEBUG), &debug_file)
        {
            let hole = page_of(u64::from(directory_rva));
            let (memory_answer, read_back_answer) = with_hole(&mut memory, base, hole, |memory| {
                doors_over_debug(memory, base)
            });
            tally.directory_holes += 1;
            let refused = |answer: &Result<Vec<DebugEntry>, PeDebugError>| {
                matches!(answer, Err(PeDebugError::Unreadable { .. }))
            };
            if !refused(&memory_answer) || !refused(&read_back_answer) {
                failures.push(format!(
                    "{name}: the page at RVA {hole:#x} under the debug directory removed: memory {memory_answer:?}\n  read back {read_back_answer:?}"
                ));
            } else if memory_answer != read_back_answer {
                failures.push(format!(
                    "{name}: the debug directory hole at RVA {hole:#x}: the doors refuse differently: memory {memory_answer:?}, read back {read_back_answer:?}"
                ));
            }

            // (b) A hole under one payload on a page the directory does not
            // touch: that entry alone is NotRead, every other as in (a).
            let directory_pages = page_of(u64::from(directory_rva))
                ..=page_of(u64::from(directory_rva) + u64::from(directory_size) - 1);
            let payload_page = entries
                .iter()
                .filter(|entry| entry.rva != 0 && entry.size != 0)
                .filter(|entry| !matches!(entry.payload, DebugPayload::NotRead { .. }))
                .map(|entry| page_of(u64::from(entry.rva)))
                .find(|page| !directory_pages.contains(page) && *page != 0);
            if let Some(hole) = payload_page {
                let (memory_answer, read_back_answer) =
                    with_hole(&mut memory, base, hole, |memory| {
                        doors_over_debug(memory, base)
                    });
                tally.payload_holes += 1;
                let expected: Vec<DebugEntry> = entries
                    .iter()
                    .map(|entry| {
                        let start = u64::from(entry.rva);
                        let end = start + u64::from(entry.size);
                        let touched =
                            entry.rva != 0 && entry.size != 0 && start < hole + PAGE && end > hole;
                        if !touched {
                            return entry.clone();
                        }
                        let mut entry = entry.clone();
                        entry.payload = match memory_answer.as_ref().ok().and_then(|got| {
                            got.iter()
                                .find(|got| got.rva == entry.rva && got.kind == entry.kind)
                                .map(|got| got.payload.clone())
                        }) {
                            Some(payload @ DebugPayload::NotRead { .. }) => payload,
                            _ => DebugPayload::Other(b"expected NotRead (Unreadable)".to_vec()),
                        };
                        entry
                    })
                    .collect();
                let not_read_unreadable = |answer: &Result<Vec<DebugEntry>, PeDebugError>| {
                    answer.as_ref().is_ok_and(|got| {
                        got.iter().all(|entry| match &entry.payload {
                            DebugPayload::NotRead { refusal, .. } => {
                                matches!(refusal, PeDebugError::Unreadable { .. })
                            }
                            _ => true,
                        })
                    })
                };
                if memory_answer.as_ref().ok() != Some(&expected)
                    || read_back_answer != memory_answer
                    || !not_read_unreadable(&memory_answer)
                {
                    failures.push(format!(
                        "{name}: the page at RVA {hole:#x} under a debug payload removed: expected {expected:?}\n  memory {memory_answer:?}\n  read back {read_back_answer:?}"
                    ));
                }
            }
        }

        // (b) A hole in the middle of the `.pdata` table.
        if let (Some((directory_rva, directory_size)), Ok(table)) =
            (image.data_directory(EXCEPTION), &exception_file)
            && image.is_64_bit()
            && !table.is_empty()
        {
            let hole = page_of(u64::from(directory_rva) + u64::from(directory_size) / 2);
            let (memory_answer, read_back_answer) = with_hole(&mut memory, base, hole, |memory| {
                let read_back = PeImage::from_mapped_memory(memory, base)
                    .unwrap_or_else(|error| panic!("{name}: read back: {error:#}"));
                (
                    exception_shape(read_pe_exception_directory_from_memory_typed(memory, base)),
                    exception_shape(read_pe_exception_directory_typed(&read_back)),
                )
            });
            tally.pdata_holes += 1;
            let refused = |answer: &Result<Vec<PeRuntimeFunction>, PeExceptionError>| {
                matches!(answer, Err(PeExceptionError::Unreadable { .. }))
            };
            if !refused(&memory_answer)
                || !refused(&read_back_answer)
                || memory_answer != read_back_answer
            {
                failures.push(format!(
                    "{name}: the page at RVA {hole:#x} in the middle of .pdata removed: memory {:?}, read back {:?}",
                    memory_answer.as_ref().map(Vec::len),
                    read_back_answer.as_ref().map(Vec::len),
                ));
            }
        }
    }

    /// The memory door, and the file door over the image read back out of
    /// the memory.
    fn doors_over_debug(
        memory: &OwnedMemory,
        base: u64,
    ) -> (
        Result<Vec<DebugEntry>, PeDebugError>,
        Result<Vec<DebugEntry>, PeDebugError>,
    ) {
        let read_back = PeImage::from_mapped_memory(memory, base)
            .unwrap_or_else(|error| panic!("read back at {base:#x}: {error:#}"));
        (
            debug_shape(read_pe_debug_directory_from_memory_typed(memory, base)),
            debug_shape(read_pe_debug_directory_typed(&read_back)),
        )
    }
}
