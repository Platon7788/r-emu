//! The host process must not die on hostile input — wave 6 task H1.
//!
//! A crafted input that kills the process reading it (a stack overflow,
//! `0xC00000FD`, which `catch_unwind` cannot catch; a panic in a debug
//! build) is the one answer a library pointed at untrusted PEs, dumps and
//! guest code may never give. Every test here builds its hostile input
//! **from a recipe** — no crash input is checked in — and asserts that the
//! answer is `Ok` or a named `Err`, in the debug build `cargo test` runs.
//!
//! - **Dumps** (G8-1, G8-2): a captured range in the last page of the
//!   address space, where the next page start does not fit in a `u64`; a
//!   memory-info list longer than [`MAX_MEMORY_INFO_ROWS`]; more `MEM_IMAGE`
//!   allocations than [`MAX_HIDDEN_MODULES`]. The minidumps are laid by
//!   hand below (the `minidumpapiset.h` layouts), because no dump writer
//!   produces these shapes.
//! - **Names** (G6-1, G6-2, G6-3): the worst shape measured for each
//!   demangler, at the length ceiling each entry point enforces, through
//!   every public entry point that reaches a demangler — from a caller
//!   thread whose stack is far smaller than the demangler needs, which is
//!   the point: the demanglers run on a stack rdex owns, not the caller's.
//!
//! The guest-code member of the class (G-S1, a handler that continues every
//! exception) needs the SEH fixture and lives in `seh_host_oracle.rs`.

use rdex::demangle::DemangleError;
use rdex::limits::{
    MAX_DEMANGLED_LEN, MAX_HIDDEN_MODULES, MAX_MANGLED_LENGTH, MAX_MEMORY_INFO_ROWS,
    MAX_MSVC_MANGLED_LENGTH,
};
use rdex::minidump_loader::MinidumpLoader;
use rdex::symbolizer::{ResolvedSymbol, SymbolInfo, SymbolSource};
use rdex::{HiddenEvidence, HiddenModule};
use std::path::PathBuf;

// ===========================================================================
// minidumpapiset.h, by hand
// ===========================================================================

/// `'MDMP'` little-endian, and the version the writer stamps.
const MINIDUMP_SIGNATURE: u32 = 0x504d_444d;
const MINIDUMP_VERSION: u32 = 42899;
/// `MINIDUMP_HEADER` is 32 bytes; a `MINIDUMP_DIRECTORY` entry 12.
const HEADER_SIZE: u32 = 32;
const DIRECTORY_ENTRY_SIZE: u32 = 12;

/// `MINIDUMP_STREAM_TYPE`.
const MEMORY_LIST_STREAM: u32 = 5;
const SYSTEM_INFO_STREAM: u32 = 7;
const MEMORY_INFO_LIST_STREAM: u32 = 16;

/// `PROCESSOR_ARCHITECTURE_AMD64` in the 56-byte `MINIDUMP_SYSTEM_INFO`,
/// which the loader requires.
const PROCESSOR_ARCHITECTURE_AMD64: u16 = 9;
const SYSTEM_INFO_SIZE: usize = 56;

/// `MINIDUMP_MEMORY_INFO_LIST { SizeOfHeader, SizeOfEntry, NumberOfEntries
/// u64 }`, then 48-byte `MINIDUMP_MEMORY_INFO { BaseAddress, AllocationBase,
/// AllocationProtect u32, pad, RegionSize, State, Protect, Type, pad }`.
const MEMORY_INFO_LIST_HEADER: u32 = 16;
const MEMORY_INFO_SIZE: u32 = 48;

const MEM_COMMIT: u32 = 0x1000;
const MEM_FREE: u32 = 0x1_0000;
const MEM_IMAGE: u32 = 0x100_0000;
const PAGE_EXECUTE_READ: u32 = 0x20;
const PAGE_NOACCESS: u32 = 0x01;

/// One `MINIDUMP_MEMORY_INFO`.
#[derive(Clone, Copy)]
struct InfoRow {
    base: u64,
    allocation_base: u64,
    size: u64,
    state: u32,
    protect: u32,
    kind: u32,
}

/// A committed `MEM_IMAGE` row, executable, that is its own allocation.
fn image_row(base: u64, size: u64) -> InfoRow {
    InfoRow {
        base,
        allocation_base: base,
        size,
        state: MEM_COMMIT,
        protect: PAGE_EXECUTE_READ,
        kind: MEM_IMAGE,
    }
}

/// A free row: counted by the ceiling, evidence of nothing.
fn free_row(base: u64) -> InfoRow {
    InfoRow {
        base,
        allocation_base: 0,
        size: 0x1000,
        state: MEM_FREE,
        protect: PAGE_NOACCESS,
        kind: 0,
    }
}

/// Assemble an x64 minidump: a system-info stream, a `MemoryListStream`
/// with `ranges` (`(start, bytes)`), and a `MemoryInfoListStream` with
/// `rows`. No module list and no thread list, so `PEB.Ldr` cannot be found
/// (`PE0074`) and every image the memory-info list shows is uncovered.
fn build_dump(ranges: &[(u64, Vec<u8>)], rows: &[InfoRow]) -> Vec<u8> {
    let stream_count = 3u32;
    let mut file = vec![0u8; (HEADER_SIZE + stream_count * DIRECTORY_ENTRY_SIZE) as usize];
    let mut directory: Vec<(u32, u32, u32)> = Vec::new();
    let rva = |file: &Vec<u8>| u32::try_from(file.len()).expect("a fixture under 4 GiB");

    // --- SystemInfoStream ---
    let at = rva(&file);
    let mut system_info = vec![0u8; SYSTEM_INFO_SIZE];
    system_info[..2].copy_from_slice(&PROCESSOR_ARCHITECTURE_AMD64.to_le_bytes());
    file.extend_from_slice(&system_info);
    directory.push((SYSTEM_INFO_STREAM, SYSTEM_INFO_SIZE as u32, at));

    // --- the ranges' bytes, then MemoryListStream ---
    let mut descriptors = Vec::new();
    for (start, bytes) in ranges {
        let data_at = rva(&file);
        file.extend_from_slice(bytes);
        descriptors.push((*start, bytes.len() as u32, data_at));
    }
    let at = rva(&file);
    file.extend_from_slice(&(descriptors.len() as u32).to_le_bytes());
    for (start, size, data_at) in &descriptors {
        file.extend_from_slice(&start.to_le_bytes());
        file.extend_from_slice(&size.to_le_bytes());
        file.extend_from_slice(&data_at.to_le_bytes());
    }
    directory.push((MEMORY_LIST_STREAM, rva(&file) - at, at));

    // --- MemoryInfoListStream ---
    let at = rva(&file);
    file.extend_from_slice(&MEMORY_INFO_LIST_HEADER.to_le_bytes());
    file.extend_from_slice(&MEMORY_INFO_SIZE.to_le_bytes());
    file.extend_from_slice(&(rows.len() as u64).to_le_bytes());
    for row in rows {
        file.extend_from_slice(&row.base.to_le_bytes());
        file.extend_from_slice(&row.allocation_base.to_le_bytes());
        file.extend_from_slice(&row.protect.to_le_bytes());
        file.extend_from_slice(&0u32.to_le_bytes());
        file.extend_from_slice(&row.size.to_le_bytes());
        file.extend_from_slice(&row.state.to_le_bytes());
        file.extend_from_slice(&row.protect.to_le_bytes());
        file.extend_from_slice(&row.kind.to_le_bytes());
        file.extend_from_slice(&0u32.to_le_bytes());
    }
    directory.push((MEMORY_INFO_LIST_STREAM, rva(&file) - at, at));

    // --- header and directory ---
    let mut head = Vec::new();
    for word in [
        MINIDUMP_SIGNATURE,
        MINIDUMP_VERSION,
        stream_count,
        HEADER_SIZE,
        0,
        0,
    ] {
        head.extend_from_slice(&word.to_le_bytes());
    }
    head.extend_from_slice(&0u64.to_le_bytes());
    for (stream_type, size, at) in directory {
        for word in [stream_type, size, at] {
            head.extend_from_slice(&word.to_le_bytes());
        }
    }
    file[..head.len()].copy_from_slice(&head);
    file
}

/// A fixture on disk under `CARGO_TARGET_TMPDIR`, removed on drop.
struct DumpFile(PathBuf);

impl DumpFile {
    fn write(name: &str, bytes: &[u8]) -> Self {
        let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("rdex-hostile-input-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("the fixture directory");
        let path = dir.join(format!("{name}.dmp"));
        std::fs::write(&path, bytes).expect("the fixture file");
        DumpFile(path)
    }

    fn load(&self) -> MinidumpLoader<'static> {
        MinidumpLoader::load(&self.0).expect("the fixture must load: its streams are sound")
    }
}

impl Drop for DumpFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

// ===========================================================================
// G8-1: a captured range in the last page
// ===========================================================================

/// A captured range that starts in the last page of the address space
/// (`0xFFFF_FFFF_FFFF_F001` and up, not page-aligned) has no page start
/// inside it, and the next page start does not fit in a `u64`. The header
/// sweep rounded it up with `next_multiple_of`, which panics in a debug
/// build (`attempt to add with overflow`) and wraps in release; it now asks
/// `checked_next_multiple_of` and skips the range, which holds no page
/// start to sweep. The one ordinary `MEM_IMAGE` row beside it is still
/// reported, so the pass ran rather than stopping early.
#[test]
fn a_captured_range_in_the_last_page_is_swept_without_overflow() {
    for start in [0xFFFF_FFFF_FFFF_F001u64, 0xFFFF_FFFF_FFFF_FFF0] {
        let bytes = vec![0x4D; 0x0F];
        let dump = build_dump(&[(start, bytes)], &[image_row(0x1_0000, 0x1000)]);
        let file = DumpFile::write(&format!("last-page-{start:x}"), &dump);
        let loader = file.load();
        let (found, diagnostics) = loader
            .hidden_modules_with_diagnostics()
            .unwrap_or_else(|error| panic!("a range at {start:#x} is refused: {error:#}"));
        assert_eq!(
            found,
            [HiddenModule {
                base: 0x1_0000,
                size: 0x1000,
                evidence: HiddenEvidence::ImageRegionNotInList {
                    region: (0x1_0000, 0x1000),
                    section_count: None,
                },
            }],
            "range at {start:#x}: exactly the MEM_IMAGE row, and nothing from the last page; diagnostics:\n{diagnostics}"
        );
    }
}

// ===========================================================================
// G8-2: the memory-info pass is bounded, and not quadratic
// ===========================================================================

/// A memory-info list longer than [`MAX_MEMORY_INFO_ROWS`] is not walked:
/// the diagnostic door reports `PE0080` naming the ceiling and the count
/// (the header sweep and the `MEM_IMAGE` evidence not run), and the strict
/// door refuses with the same words.
#[test]
fn a_memory_info_list_past_the_ceiling_is_refused_by_name() {
    let rows: Vec<InfoRow> = (0..=MAX_MEMORY_INFO_ROWS as u64)
        .map(|index| free_row(0x1_0000 + index * 0x1000))
        .collect();
    let dump = build_dump(&[], &rows);
    let file = DumpFile::write("too-many-rows", &dump);
    let loader = file.load();

    let (found, diagnostics) = loader
        .hidden_modules_with_diagnostics()
        .expect("the diagnostic door goes on past a refused list");
    assert!(found.is_empty(), "{found:?}");
    let refusals = diagnostics.by_code("PE0080");
    assert_eq!(refusals.len(), 1, "{diagnostics}");
    let message = &refusals[0].message;
    assert!(
        message.contains("MAX_MEMORY_INFO_ROWS")
            && message.contains(&(MAX_MEMORY_INFO_ROWS + 1).to_string()),
        "the refusal names the ceiling and the count: {message}"
    );

    // The strict door refuses too. This dump has no `PEB.Ldr` either, and
    // the strict door names the first evidence it could not check, which
    // is the loader's lists (`PE0074`); `PE0080` is one of the codes it
    // refuses on, pinned beside `PE0074` in `minidump_modules::strict`.
    assert!(
        loader.hidden_modules().is_err(),
        "the strict door refuses a list it did not walk"
    );
}

/// The module set holds a memory-info list to the same ceiling as the hidden
/// door: exactly [`MAX_MEMORY_INFO_ROWS`] rows are walked, one more is not,
/// and the `PE0222` says why by the ceiling's name.
#[test]
fn the_module_set_walks_a_memory_info_list_up_to_the_ceiling_and_no_further() {
    let past_the_ceiling = |set: &rdex::ModuleSet| {
        set.diagnostics
            .by_code("PE0222")
            .iter()
            .any(|entry| entry.message.contains("MAX_MEMORY_INFO_ROWS"))
    };
    for (count, refused) in [
        (MAX_MEMORY_INFO_ROWS, false),
        (MAX_MEMORY_INFO_ROWS + 1, true),
    ] {
        let rows: Vec<InfoRow> = (0..count as u64)
            .map(|index| free_row(0x1_0000 + index * 0x1000))
            .collect();
        let file = DumpFile::write(&format!("set-rows-{count}"), &build_dump(&[], &rows));
        let set = file.load().module_set().expect("the set is not refused");
        assert_eq!(
            past_the_ceiling(&set),
            refused,
            "{count} rows: {}",
            set.diagnostics
        );
    }
}

/// More uncovered `MEM_IMAGE` allocations than [`MAX_HIDDEN_MODULES`] —
/// each row its own allocation, no module list to cover any — is refused
/// by name on both doors rather than returned as a list the ceiling was
/// meant to prevent; one fewer is answered in full.
#[test]
fn more_hidden_images_than_the_ceiling_are_refused_by_name() {
    let rows = |count: usize| -> Vec<InfoRow> {
        (0..count as u64)
            .map(|index| image_row(0x1_0000 + index * 0x2000, 0x1000))
            .collect()
    };

    let at_the_ceiling = DumpFile::write(
        "hidden-at-ceiling",
        &build_dump(&[], &rows(MAX_HIDDEN_MODULES)),
    );
    let (found, _) = at_the_ceiling
        .load()
        .hidden_modules_with_diagnostics()
        .expect("exactly the ceiling is answered");
    assert_eq!(found.len(), MAX_HIDDEN_MODULES);

    let past = DumpFile::write(
        "hidden-past-ceiling",
        &build_dump(&[], &rows(MAX_HIDDEN_MODULES + 1)),
    );
    let loader = past.load();
    let error = loader
        .hidden_modules_with_diagnostics()
        .expect_err("one past the ceiling is refused");
    assert!(
        error.to_string().contains("MAX_HIDDEN_MODULES"),
        "{error:#}"
    );
    let error = loader.hidden_modules().expect_err("and on the strict door");
    assert!(
        error.to_string().contains("MAX_HIDDEN_MODULES"),
        "{error:#}"
    );
}

// ===========================================================================
// The object census reads the module set (the integration of task MODSRC)
// ===========================================================================

/// The census over a fixture dump, with no heaps.
fn census_of(loader: &MinidumpLoader<'_>) -> rdex::objects::Census {
    let heaps = rdex::dump_heap::DumpHeaps::from_parts(Vec::new(), Vec::new());
    rdex::objects::census_of_dump(loader, &heaps, &rdex::objects::CensusOptions::new())
        .expect("no probe, so no cancel")
}

/// The first page of a mapped x64 image at `base`: `SizeOfImage` `0x3000`,
/// `SizeOfHeaders` `0x400` and the first section at `0x1000`, so the gap
/// between them is zero (the mapped layout); a `.text` at `0x1000` and a
/// writable `.data` at `0x2000`, neither of which the dump captures. No export
/// and no debug directory, so no source names it.
fn mapped_image_header(base: u64) -> Vec<u8> {
    let mut page = vec![0u8; 0x1000];
    page[..2].copy_from_slice(b"MZ");
    page[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
    let pe = 0x80;
    page[pe..pe + 4].copy_from_slice(b"PE\0\0");
    let coff = pe + 4;
    page[coff..coff + 2].copy_from_slice(&0x8664u16.to_le_bytes());
    page[coff + 2..coff + 4].copy_from_slice(&2u16.to_le_bytes());
    page[coff + 16..coff + 18].copy_from_slice(&0xf0u16.to_le_bytes());
    page[coff + 18..coff + 20].copy_from_slice(&0x2022u16.to_le_bytes());
    let opt = coff + 20;
    page[opt..opt + 2].copy_from_slice(&0x20bu16.to_le_bytes());
    page[opt + 24..opt + 32].copy_from_slice(&base.to_le_bytes());
    page[opt + 32..opt + 36].copy_from_slice(&0x1000u32.to_le_bytes());
    page[opt + 36..opt + 40].copy_from_slice(&0x200u32.to_le_bytes());
    page[opt + 56..opt + 60].copy_from_slice(&0x3000u32.to_le_bytes());
    page[opt + 60..opt + 64].copy_from_slice(&0x400u32.to_le_bytes());
    page[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes());
    let sections = opt + 0xf0;
    for (index, (name, va, characteristics)) in [
        (b".text\0\0\0", 0x1000u32, 0x6000_0020u32),
        (b".data\0\0\0", 0x2000, 0xc000_0040),
    ]
    .into_iter()
    .enumerate()
    {
        let at = sections + index * 40;
        page[at..at + 8].copy_from_slice(name);
        page[at + 8..at + 12].copy_from_slice(&0x1000u32.to_le_bytes());
        page[at + 12..at + 16].copy_from_slice(&va.to_le_bytes());
        page[at + 16..at + 20].copy_from_slice(&0x200u32.to_le_bytes());
        page[at + 20..at + 24].copy_from_slice(&(0x400 + index as u32 * 0x200).to_le_bytes());
        page[at + 36..at + 40].copy_from_slice(&characteristics.to_le_bytes());
    }
    page
}

/// An image the dump's module list does not hold — a `MEM_IMAGE` allocation
/// with a mapped header, the manual-map shape — is a module of the census: it
/// is ranked, analysed and said about. Before the census read the module set it
/// iterated `list_modules`, which is empty here, so the image was never
/// analysed, its code was no frame boundary, and nothing said so. Its `.data`
/// is neither in the dump nor in any file, so its analysis ends in a `PE0190`
/// whose subject is the image's label — its base, because no source names it —
/// and the set's own `PE0220` saying it is unnamed is among the census's
/// refusals.
#[test]
fn an_image_only_the_module_set_shows_is_analysed_by_the_census() {
    let base = 0x7ff6_0000_0000u64;
    let file = DumpFile::write(
        "census-set-only-image",
        &build_dump(
            &[(base, mapped_image_header(base))],
            &[image_row(base, 0x3000)],
        ),
    );
    let loader = file.load();
    assert!(loader.list_modules().is_empty(), "the stream holds nothing");
    let set = loader.module_set().expect("the set is built");
    assert_eq!(
        set.modules
            .iter()
            .map(|m| (m.base, m.size))
            .collect::<Vec<_>>(),
        [(base, 0x3000)],
        "{set:?}"
    );

    let census = census_of(&loader);
    let label = format!("{base:#x}");
    let codes: Vec<(&str, &str)> = census
        .refusals
        .iter()
        .map(|r| (r.code, r.subject.as_str()))
        .collect();
    assert!(
        census
            .refusals
            .iter()
            .any(|r| r.code == "PE0190" && r.subject == label),
        "the image is analysed under its label: {codes:?}"
    );
    assert!(
        census
            .refusals
            .iter()
            .any(|r| r.code == "PE0220" && r.message.contains(&label[2..])),
        "the set's PE0220 is among the census's refusals: {codes:?}"
    );
    assert!(
        !census.refusals.iter().any(|r| r.subject == "module set"),
        "the set was built, so no fallback is named: {codes:?}"
    );
}

/// A dump built to exhaust the module set's reader — one `MEM_IMAGE`
/// allocation past [`MAX_HIDDEN_MODULES`] — gets no set, and the census falls
/// back to the module list by name: a `PE0194` with subject `module set`
/// carrying the ceiling, and `modules_cut` among the reasons its types are not
/// proven whole. It never falls back in silence.
#[test]
fn the_census_names_its_fallback_when_the_module_set_is_refused() {
    let rows: Vec<InfoRow> = (0..MAX_HIDDEN_MODULES as u64 + 1)
        .map(|index| image_row(0x1_0000 + index * 0x2000, 0x1000))
        .collect();
    let file = DumpFile::write("census-set-refused", &build_dump(&[], &rows));
    let loader = file.load();
    assert!(loader.module_set().is_err(), "the set is refused");

    let census = census_of(&loader);
    let fallback: Vec<_> = census
        .refusals
        .iter()
        .filter(|r| r.subject == "module set")
        .collect();
    assert_eq!(fallback.len(), 1, "{:?}", census.refusals);
    assert_eq!(fallback[0].code, "PE0194");
    assert!(
        fallback[0].message.contains("MAX_HIDDEN_MODULES")
            && fallback[0].message.contains("module list alone"),
        "{}",
        fallback[0].message
    );
    assert!(
        census
            .types_open
            .contains(&rdex::objects::TypesReason::ModulesCut),
        "{:?}",
        census.types_open
    );
}
// ===========================================================================
// G6-1, G6-2, G6-3: the demanglers, at each entry point's ceiling
// ===========================================================================

/// The caller's stack for every name below: 256 KiB, a quarter of a Windows
/// main thread and an eighth of a test thread. Each worst shape needs far
/// more than this on a debug build (MSVC 41 MiB, Itanium 3.7 MiB, Rust
/// 0.5 MiB — `DEMANGLER_STACK_SIZE`'s table), so a demangler that ran on
/// the caller's stack would kill this process; the wrappers run it on the
/// stack rdex owns.
const SMALL_CALLER_STACK: usize = 256 << 10;

/// Run `probe` on a thread with [`SMALL_CALLER_STACK`] and hand back what
/// it returned.
fn on_a_small_stack<T: Send + 'static>(probe: impl FnOnce() -> T + Send + 'static) -> T {
    std::thread::Builder::new()
        .stack_size(SMALL_CALLER_STACK)
        .spawn(probe)
        .expect("a small-stack thread")
        .join()
        .expect("the probe returned")
}

/// `prefix` + `unit`×n + `middle` + `tail`×n + `suffix`, with n the largest
/// that keeps the name within `length` bytes (exactly `length` for a
/// one-byte unit, within one unit of it otherwise) — the recipe for each
/// worst shape, so no hostile name is written out anywhere.
fn nested(
    prefix: &str,
    unit: &str,
    middle: &str,
    tail: &str,
    suffix: &str,
    length: usize,
) -> String {
    let fixed = prefix.len() + middle.len() + suffix.len();
    let n = (length - fixed) / (unit.len() + tail.len());
    let name = format!(
        "{prefix}{}{middle}{}{suffix}",
        unit.repeat(n),
        tail.repeat(n)
    );
    // Pad to exactly `length` with repeats of the unit, so the name sits at
    // the ceiling and not a few bytes under it.
    let short = length - name.len();
    if short > 0 && tail.is_empty() {
        return format!(
            "{prefix}{}{middle}{suffix}",
            unit.repeat(n + short / unit.len())
        );
    }
    name
}

/// The worst MSVC shape measured, a `P` pointer chain (one recursion a
/// byte, through the MSVC demangler's two largest frames), as a symbol, as a
/// non-class descriptor and inside a class descriptor's template argument
/// — each exactly [`MAX_MSVC_MANGLED_LENGTH`] bytes.
fn msvc_worst() -> [String; 3] {
    let at = MAX_MSVC_MANGLED_LENGTH;
    [
        nested("?x@@3", "P", "M", "", "", at),
        nested(".", "P", "M", "", "", at),
        nested(".?AV?$A@", "P", "M", "", "@@", at),
    ]
}

/// The worst Itanium shapes measured, both stopped by `cpp_demangle`'s own
/// counter, at [`MAX_MANGLED_LENGTH`] bytes: a `decltype` expression chain
/// (the deepest frames, 3.7 MiB in debug) and a `P` pointer chain (the
/// shape that killed a debug build at 64 pointers, G6-2).
fn itanium_worst() -> [String; 2] {
    let at = MAX_MANGLED_LENGTH;
    [
        nested("_Z1fIDt", "ad", "L_Z1gE", "", "EEvv", at),
        nested("_Z1f", "P", "i", "", "", at),
    ]
}

/// The worst Rust v0 shapes measured, stopped by `rustc-demangle`'s own
/// counter, at [`MAX_MANGLED_LENGTH`] bytes: nested paths and a reference
/// chain.
fn rust_worst() -> [String; 2] {
    let at = MAX_MANGLED_LENGTH;
    [
        nested("_R", "Nv", "C1a", "1f", "", at),
        nested("_RINvC1a1f", "R", "h", "", "E", at),
    ]
}

/// Fail unless the demangler ran: a rendering or any refusal but
/// [`DemangleError::NoStack`].
fn answered<T: std::fmt::Debug>(name: &str, result: &Result<T, DemangleError>) {
    if let Err(DemangleError::NoStack { reason, .. }) = result {
        panic!("`{}…`: the demangler was not run: {reason}", &name[..40]);
    }
}

/// The symbolizer's door: `ResolvedSymbol::demangled` on a symbol named
/// `name`.
fn symbolizer_demangled(name: &str) -> Option<String> {
    // A PDB-recorded name: the source that hands names to the demangler.
    let symbol = SymbolInfo::new(
        Some(name.to_string()),
        "hostile.dll".into(),
        SymbolSource::Pdb,
    );
    ResolvedSymbol {
        symbol: &symbol,
        offset: 0,
    }
    .demangled()
}

/// G6-1: every MSVC entry point — `demangle::msvc`, `demangle::any`,
/// `demangle::msvc_structured` (task DEMANGLE-SIG) and
/// the symbolizer's `ResolvedSymbol::demangled` — answers the worst shape
/// at the ceiling from a 256 KiB caller stack. Before task H1, 774 bytes of
/// this shape killed a release build and 118 a debug one.
#[test]
fn every_msvc_entry_point_answers_the_worst_name_at_its_ceiling() {
    on_a_small_stack(|| {
        for name in msvc_worst() {
            assert_eq!(name.len(), MAX_MSVC_MANGLED_LENGTH, "{}", &name[..16]);
            answered(&name, &rdex::demangle::msvc(&name));
            // Task DEMANGLE-SIG: the structured door too, and a structure it
            // gives renders and drops on this stack.
            let structured = rdex::demangle::msvc_structured(&name);
            answered(&name, &structured);
            if let Ok(Ok(symbol)) = structured.map(|s| s.structure) {
                let _ = symbol.to_string();
            }
            if name.starts_with('?') || name.starts_with(".?A") {
                answered(&name, &rdex::demangle::any(&name));
                let _ = symbolizer_demangled(&name);
            }
        }
        let refused = rdex::demangle::msvc_structured(&format!("{}P", msvc_worst()[0]));
        assert!(
            matches!(refused, Err(DemangleError::TooLong { max, .. }) if max == MAX_MSVC_MANGLED_LENGTH),
            "{refused:?}"
        );
        // One byte past the ceiling is refused by length, by name.
        let past = format!("{}P", msvc_worst()[0]);
        let refused = rdex::demangle::msvc(&past).expect_err("past the ceiling");
        assert!(
            matches!(refused, DemangleError::TooLong { max, .. } if max == MAX_MSVC_MANGLED_LENGTH),
            "{refused}"
        );
        assert!(
            refused.to_string().contains("MAX_MSVC_MANGLED_LENGTH"),
            "{refused}"
        );
    });
}

/// G6-2: every Itanium entry point — `demangle::itanium`, `demangle::any`,
/// `itanium_symbols::class_name` (the RTTI reader's) and the symbolizer —
/// answers the worst shapes at the ceiling from a 256 KiB caller stack; the
/// crate's own counter refuses them, on a stack deep enough for the counter
/// to be reached in a debug build.
#[test]
fn every_itanium_entry_point_answers_the_worst_name_at_its_ceiling() {
    on_a_small_stack(|| {
        for name in itanium_worst() {
            assert!(
                name.len() > MAX_MANGLED_LENGTH - 4 && name.len() <= MAX_MANGLED_LENGTH,
                "within one unit of the ceiling: {} bytes",
                name.len()
            );
            let result = rdex::demangle::itanium(&name);
            answered(&name, &result);
            assert!(
                matches!(&result, Err(DemangleError::Rejected { reason, .. }) if reason.contains("recursion")),
                "cpp_demangle's own counter refuses it: {:?}",
                result.as_ref().map(String::len)
            );
            answered(&name, &rdex::demangle::any(&name));
            let zts = format!("_ZTS{}", &name[4..]);
            assert_eq!(rdex::demangle::itanium_symbols::class_name(&zts), None);
            assert_eq!(symbolizer_demangled(&name), None);
        }
        let past = format!("{}i", itanium_worst()[1]);
        let refused = rdex::demangle::itanium(&past).expect_err("past the ceiling");
        assert!(
            matches!(refused, DemangleError::TooLong { max, .. } if max == MAX_MANGLED_LENGTH),
            "{refused}"
        );
    });
}

/// Every Rust entry point answers the worst shapes at the ceiling from a
/// 256 KiB caller stack.
#[test]
fn every_rust_entry_point_answers_the_worst_name_at_its_ceiling() {
    on_a_small_stack(|| {
        for name in rust_worst() {
            assert!(
                name.len() > MAX_MANGLED_LENGTH - 4 && name.len() <= MAX_MANGLED_LENGTH,
                "within one unit of the ceiling: {} bytes",
                name.len()
            );
            answered(&name, &rdex::demangle::rust(&name));
            answered(&name, &rdex::demangle::any(&name));
            let _ = symbolizer_demangled(&name);
        }
        let past = format!("{}h", rust_worst()[1]);
        let refused = rdex::demangle::rust(&past).expect_err("past the ceiling");
        assert!(
            matches!(refused, DemangleError::TooLong { max, .. } if max == MAX_MANGLED_LENGTH),
            "{refused}"
        );
    });
}

/// `_RMC0` + `T`×n + `p` + `B{n+2}_E` … `B3_E`: a v0 tuple whose elements
/// are back-references to the tuples before it, so the rendering doubles
/// per back-reference — `rustc-demangle`'s own
/// `demangle_exponential_explosion` shape, generalised.
fn rust_backref_explosion(n: usize) -> String {
    const BASE62: &[u8] = b"0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
    let mut name = format!("_RMC0{}p", "T".repeat(n));
    for back in (3..=n + 2).rev() {
        name.push('B');
        name.push(BASE62[back] as char);
        name.push_str("_E");
    }
    name
}

/// G6-3: a Rust name whose back-references expand past
/// [`MAX_DEMANGLED_LEN`] is refused **while it renders**, by name — not
/// rendered to `rustc-demangle`'s own 1,000,000-byte stop and returned.
/// Ten back-references stay under the ceiling and are rendered in full.
#[test]
fn a_rust_name_that_expands_past_the_ceiling_is_refused_while_it_renders() {
    let small = rust_backref_explosion(10);
    let rendered = rdex::demangle::rust(&small).expect("ten back-references render");
    assert!(
        rendered.len() > 4_000 && rendered.len() <= MAX_DEMANGLED_LEN,
        "{}",
        rendered.len()
    );

    let large = rust_backref_explosion(16);
    assert!(large.len() < 100, "a {}-byte name", large.len());
    let refused = rdex::demangle::rust(&large).map(|r| r.len());
    assert!(
        matches!(refused, Err(DemangleError::RenderingTooLong { max, .. }) if max == MAX_DEMANGLED_LEN),
        "sixteen back-references expand past the ceiling: {refused:?}"
    );
    assert!(
        refused
            .unwrap_err()
            .to_string()
            .contains("MAX_DEMANGLED_LEN"),
        "the refusal names the ceiling"
    );
    assert!(matches!(
        rdex::demangle::any(&large),
        Err(DemangleError::RenderingTooLong { .. })
    ));
}

// ===========================================================================
// H1 fix round 1: the rendering cap is exact, per flavour, and holds on the
// final string even after the Itanium special-name rewrite
// ===========================================================================

/// The largest `tune` in `0..=hi` for which `render(build(tune))` is `Ok`,
/// binary-searched (the rendering grows by one byte per step of `tune`, so
/// `Ok` is a prefix of the range). Panics if the boundary is not inside the
/// bracket — a demangler-version bump that moved the arithmetic is a loud
/// failure here, not a silent pass.
fn largest_accepted(
    hi: usize,
    build: impl Fn(usize) -> String,
    render: impl Fn(&str) -> Result<String, DemangleError>,
) -> usize {
    assert!(
        render(&build(0)).is_ok(),
        "the smallest name already overflows the cap: the bracket starts too high"
    );
    assert!(
        render(&build(hi)).is_err(),
        "the largest name still fits: widen the bracket"
    );
    let (mut lo, mut hi) = (0usize, hi);
    while hi - lo > 1 {
        let mid = (lo + hi) / 2;
        if render(&build(mid)).is_ok() {
            lo = mid;
        } else {
            hi = mid;
        }
    }
    lo
}

/// Each flavour accepts a name that renders to exactly `MAX_DEMANGLED_LEN`
/// and refuses the one-byte-longer name with `RenderingTooLong` — the
/// boundary pinned on real names, shallow (one template / tuple / vtable),
/// with a fine tunable that moves the rendering one byte at a time.
#[test]
fn the_rendering_cap_is_exact_on_a_name_per_flavour() {
    // MSVC: `void f(L<class a×2000>, <31 back-references to it>, class z…)`
    // — the trailing class's identifier is the one-byte tunable; the whole
    // name stays under MAX_MSVC_MANGLED_LENGTH (input ≈ 3,030 at the cap).
    // Long identifiers rather than many template arguments: `rdex-undname`
    // counts a step per node its output walk visits (`WorkLimit`), and the
    // `L<int×500>` shape used with msvc-demangler is refused by that budget
    // before its rendering reaches the cap (task DEMANGLE-UNDNAME).
    let msvc = |ident: usize| {
        format!(
            "?f@@YAXV?$L@V{}@@@@{}V{}@@@Z",
            "a".repeat(2_000),
            "0".repeat(31),
            "z".repeat(ident + 1)
        )
    };
    let at = largest_accepted(8_000, msvc, rdex::demangle::msvc);
    assert_eq!(
        rdex::demangle::msvc(&msvc(at)).unwrap().len(),
        MAX_DEMANGLED_LEN,
        "the largest accepted MSVC name renders to exactly the cap"
    );
    assert!(
        matches!(
            rdex::demangle::msvc(&msvc(at + 1)),
            Err(DemangleError::RenderingTooLong { max, .. }) if max == MAX_DEMANGLED_LEN
        ),
        "one byte more is refused"
    );

    // Rust: a shallow tuple of usize; the function name's length is the
    // one-byte tunable (`f::<(usize,…)>` → `ffff::<(usize,…)>`).
    let rust = |fnlen: usize| {
        let name = "f".repeat(fnlen + 1);
        format!("_RINvC1a{}{name}T{}EE", name.len(), "m".repeat(13_105))
    };
    let at = largest_accepted(4_000, rust, rdex::demangle::rust);
    assert_eq!(
        rdex::demangle::rust(&rust(at)).unwrap().len(),
        MAX_DEMANGLED_LEN
    );
    assert!(matches!(
        rdex::demangle::rust(&rust(at + 1)),
        Err(DemangleError::RenderingTooLong { .. })
    ));

    // Itanium: a vtable symbol `_ZTV<n><ident>` — a special name, so the
    // returned string is the libiberty rewrite (`vtable for <ident>`), one
    // byte longer than what the crate wrote. The cap holds on that final
    // string (fix round 1, item 1), not on the pre-rewrite text.
    let itanium = |ident: usize| {
        let ident = "a".repeat(ident + 1);
        format!("_ZTV{}{ident}", ident.len())
    };
    let at = largest_accepted(MAX_MANGLED_LENGTH, itanium, rdex::demangle::itanium);
    let accepted = rdex::demangle::itanium(&itanium(at)).unwrap();
    assert_eq!(accepted.len(), MAX_DEMANGLED_LEN);
    assert!(
        accepted.starts_with("vtable for "),
        "the accepted name is the rewritten special name, and it is at the cap"
    );
    assert!(matches!(
        rdex::demangle::itanium(&itanium(at + 1)),
        Err(DemangleError::RenderingTooLong { .. })
    ));
}

/// Item 1, on its own and with the red it guards: a vtable whose crate
/// rendering `{vtable(X)}` is at or one under the cap, but whose libiberty
/// rewrite `vtable for X` crosses it. Before fix round 1 the cap was checked
/// only on the pre-rewrite text, so this came back `Ok` a byte over the cap.
#[test]
fn an_itanium_special_name_rewrite_does_not_exceed_the_cap() {
    // `{vtable(a…)}` is ident + 10; `vtable for a…` is ident + 11. Pick the
    // ident where the crate text is exactly MAX (accepted by the streaming
    // writer) and the rewrite is MAX + 1.
    let ident = "a".repeat(MAX_DEMANGLED_LEN - 10);
    let symbol = format!("_ZTV{}{ident}", ident.len());
    let result = rdex::demangle::itanium(&symbol);
    assert!(
        matches!(&result, Err(DemangleError::RenderingTooLong { max, .. }) if *max == MAX_DEMANGLED_LEN),
        "the rewrite crossing the cap is refused, not returned one byte over: {:?}",
        result.map(|s| s.len())
    );
}
