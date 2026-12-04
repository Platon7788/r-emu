//! The census's dump-side wiring (`objects/dump.rs`) over minidumps laid by
//! hand: the thread roots, the stack-base sources, the module records and the
//! refusals each says. The dumps hold a committed class-witness image mapped
//! at its base, so the census has vftable heads and reads the thread worlds
//! (a dump with no head reads no thread). Each test names the behaviour it
//! pins; `rdex/tests/mutants.recorded` names the mutants each one kills.

use std::path::PathBuf;

use super::super::dump::{CensusOptions, census_of_dump};
use super::super::{Census, TypesReason};
use crate::MinidumpLoader;
use crate::dump_heap::DumpHeaps;
use crate::pe_image::PeImage;
use remu64::memory::{MemoryTrait, OwnedMemory};

/// The x64 class witness, `/GR`, `/O2` (rdex/tests/class_witness).
const WITNESS_X64: &[u8] = include_bytes!("../../../tests/class_witness/bin/witness-x64-gr-o2.bin");
/// The x86 class witness, `/GR`, `/O2`.
const WITNESS_X86: &[u8] = include_bytes!("../../../tests/class_witness/bin/witness-x86-gr-o2.bin");

const ARCH_X86: u16 = 0;
const ARCH_AMD64: u16 = 9;
const ARCH_ARM64: u16 = 12;

const THREAD_LIST_STREAM: u32 = 3;
const MODULE_LIST_STREAM: u32 = 4;
const MEMORY_LIST_STREAM: u32 = 5;
const SYSTEM_INFO_STREAM: u32 = 7;
const MEMORY_INFO_LIST_STREAM: u32 = 16;
const THREAD_INFO_LIST_STREAM: u32 = 17;

const MEM_COMMIT: u32 = 0x1000;
const MEM_RESERVE: u32 = 0x2000;
const MEM_FREE: u32 = 0x1_0000;

/// An image mapped at its preferred base: `(base, the mapped bytes)`.
fn mapped(file: &[u8]) -> (u64, Vec<u8>) {
    let image = PeImage::load(file).expect("the witness loads");
    let base = image.base();
    let size = image.size_of_image();
    let mut memory: OwnedMemory = OwnedMemory::new();
    image.map_into(&mut memory).expect("the witness maps");
    let mut bytes = vec![0u8; usize::try_from(size).expect("a small image")];
    for (page, chunk) in bytes.chunks_mut(0x1000).enumerate() {
        let _ = memory.read(base + page as u64 * 0x1000, chunk);
    }
    (base, bytes)
}

/// One `MINIDUMP_THREAD`.
#[derive(Clone)]
struct Thread {
    id: u32,
    teb: u64,
    /// The thread list's stack descriptor: start and its bytes.
    stack: Option<(u64, Vec<u8>)>,
    /// The `CONTEXT` blob, when the thread has one.
    context: Option<Vec<u8>>,
}

/// One `MINIDUMP_MEMORY_INFO`: `(base, allocation base, size, state)`.
type InfoRow = (u64, u64, u64, u32);

/// What a fixture dump holds.
#[derive(Clone, Default)]
struct Spec {
    arch: u16,
    /// `(path, base, SizeOfImage)`.
    modules: Vec<(String, u64, u32)>,
    threads: Vec<Thread>,
    ranges: Vec<(u64, Vec<u8>)>,
    info: Option<Vec<InfoRow>>,
    /// The thread-info list's thread IDs, when it has one.
    thread_info: Option<Vec<u32>>,
    /// The `TimeDateStamp` a module record carries, by base (zero when
    /// absent).
    stamps: std::collections::BTreeMap<u64, u32>,
    /// A memory-info row's `Type`, by its base (`MEM_PRIVATE` when absent).
    kinds: std::collections::BTreeMap<u64, u32>,
    /// A memory-info row's `Protect`, by its base (`PAGE_READWRITE` when
    /// absent).
    protections: std::collections::BTreeMap<u64, u32>,
}

/// A `CONTEXT_AMD64` with `rip` and `rsp`.
fn context64(rip: u64, rsp: u64) -> Vec<u8> {
    let mut ctx = vec![0u8; 1232];
    ctx[48..52].copy_from_slice(&0x0010_001Fu32.to_le_bytes());
    ctx[52..56].copy_from_slice(&0x1f80u32.to_le_bytes());
    ctx[256 + 24..256 + 28].copy_from_slice(&0x1f80u32.to_le_bytes());
    ctx[152..160].copy_from_slice(&rsp.to_le_bytes());
    ctx[248..256].copy_from_slice(&rip.to_le_bytes());
    ctx
}

/// A `CONTEXT_X86` with `eip` and `esp`.
fn context32(eip: u32, esp: u32) -> Vec<u8> {
    let mut ctx = vec![0u8; 716];
    ctx[0..4].copy_from_slice(&0x0001_003Fu32.to_le_bytes());
    ctx[184..188].copy_from_slice(&eip.to_le_bytes());
    ctx[196..200].copy_from_slice(&esp.to_le_bytes());
    ctx
}

/// A 64-bit TEB page at `teb`: `StackBase`, `StackLimit` and its self-pointer.
fn teb64(teb: u64, stack_base: u64, stack_limit: u64) -> (u64, Vec<u8>) {
    let mut page = vec![0u8; 0x1000];
    page[0x08..0x10].copy_from_slice(&stack_base.to_le_bytes());
    page[0x10..0x18].copy_from_slice(&stack_limit.to_le_bytes());
    page[0x30..0x38].copy_from_slice(&teb.to_le_bytes());
    (teb, page)
}

/// A 32-bit TEB page at `teb`.
fn teb32(teb: u32, stack_base: u32, stack_limit: u32) -> (u64, Vec<u8>) {
    let mut page = vec![0u8; 0x1000];
    page[0x04..0x08].copy_from_slice(&stack_base.to_le_bytes());
    page[0x08..0x0c].copy_from_slice(&stack_limit.to_le_bytes());
    page[0x18..0x1c].copy_from_slice(&teb.to_le_bytes());
    (u64::from(teb), page)
}

fn put(out: &mut Vec<u8>, bytes: &[u8]) -> u32 {
    let at = u32::try_from(out.len()).expect("a fixture under 4 GiB");
    out.extend_from_slice(bytes);
    at
}

fn le32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn le64(out: &mut Vec<u8>, v: u64) {
    out.extend_from_slice(&v.to_le_bytes());
}

/// The dump's bytes: the header, every referenced blob, the streams, then the
/// directory.
fn build(spec: &Spec) -> Vec<u8> {
    let mut streams: Vec<(u32, Vec<u8>)> = Vec::new();
    let mut out = vec![0u8; 32];

    let mut system = Vec::new();
    system.extend_from_slice(&spec.arch.to_le_bytes());
    system.extend_from_slice(&6u16.to_le_bytes());
    system.extend_from_slice(&0u16.to_le_bytes());
    system.extend_from_slice(&[8, 1]);
    le32(&mut system, 10);
    le32(&mut system, 0);
    le32(&mut system, 22631);
    le32(&mut system, 2);
    le32(&mut system, 0);
    system.extend_from_slice(&[0u8; 4]);
    system.extend_from_slice(&[0u8; 24]);
    streams.push((SYSTEM_INFO_STREAM, system));

    let mut modules = Vec::new();
    le32(&mut modules, spec.modules.len() as u32);
    for (path, base, size) in &spec.modules {
        let wide: Vec<u16> = path.encode_utf16().collect();
        let mut name = Vec::new();
        le32(&mut name, (wide.len() * 2) as u32);
        for unit in wide {
            name.extend_from_slice(&unit.to_le_bytes());
        }
        name.extend_from_slice(&[0, 0]);
        let name_at = put(&mut out, &name);
        le64(&mut modules, *base);
        le32(&mut modules, *size);
        le32(&mut modules, 0);
        le32(&mut modules, spec.stamps.get(base).copied().unwrap_or(0));
        le32(&mut modules, name_at);
        modules.extend_from_slice(&[0u8; 52 + 8 + 8 + 16]);
    }
    streams.push((MODULE_LIST_STREAM, modules));

    let mut threads = Vec::new();
    le32(&mut threads, spec.threads.len() as u32);
    for t in &spec.threads {
        let (stack_start, stack_size, stack_at) = match &t.stack {
            Some((start, bytes)) => (*start, bytes.len() as u32, put(&mut out, bytes)),
            None => (0, 0, 0),
        };
        let (ctx_size, ctx_at) = match &t.context {
            Some(ctx) => (ctx.len() as u32, put(&mut out, ctx)),
            None => (0, 0),
        };
        le32(&mut threads, t.id);
        threads.extend_from_slice(&[0u8; 12]);
        le64(&mut threads, t.teb);
        le64(&mut threads, stack_start);
        le32(&mut threads, stack_size);
        le32(&mut threads, stack_at);
        le32(&mut threads, ctx_size);
        le32(&mut threads, ctx_at);
    }
    streams.push((THREAD_LIST_STREAM, threads));

    let mut memory = Vec::new();
    le32(&mut memory, spec.ranges.len() as u32);
    for (start, bytes) in &spec.ranges {
        let at = put(&mut out, bytes);
        le64(&mut memory, *start);
        le32(&mut memory, bytes.len() as u32);
        le32(&mut memory, at);
    }
    streams.push((MEMORY_LIST_STREAM, memory));

    if let Some(rows) = &spec.info {
        let mut info = Vec::new();
        le32(&mut info, 16);
        le32(&mut info, 48);
        le64(&mut info, rows.len() as u64);
        for &(base, allocation, size, state) in rows {
            le64(&mut info, base);
            le64(&mut info, allocation);
            le32(&mut info, 0x04);
            le32(&mut info, 0);
            le64(&mut info, size);
            le32(&mut info, state);
            le32(
                &mut info,
                spec.protections.get(&base).copied().unwrap_or(0x04),
            );
            le32(
                &mut info,
                spec.kinds.get(&base).copied().unwrap_or(0x2_0000),
            );
            le32(&mut info, 0);
        }
        streams.push((MEMORY_INFO_LIST_STREAM, info));
    }

    if let Some(ids) = &spec.thread_info {
        let mut info = Vec::new();
        le32(&mut info, 12);
        le32(&mut info, 64);
        le32(&mut info, ids.len() as u32);
        for id in ids {
            le32(&mut info, *id);
            info.extend_from_slice(&[0u8; 60]);
        }
        streams.push((THREAD_INFO_LIST_STREAM, info));
    }

    let mut directory = Vec::new();
    for (kind, blob) in &streams {
        let at = put(&mut out, blob);
        directory.push((*kind, blob.len() as u32, at));
    }
    let directory_at = u32::try_from(out.len()).expect("a fixture under 4 GiB");
    for &(kind, size, at) in &directory {
        le32(&mut out, kind);
        le32(&mut out, size);
        le32(&mut out, at);
    }
    out[0..4].copy_from_slice(&0x504d_444du32.to_le_bytes());
    out[4..8].copy_from_slice(&42899u32.to_le_bytes());
    out[8..12].copy_from_slice(&(directory.len() as u32).to_le_bytes());
    out[12..16].copy_from_slice(&directory_at.to_le_bytes());
    out
}

/// A fixture dump on disk, deleted when dropped.
struct DumpFile(PathBuf);

impl DumpFile {
    fn write(tag: &str, spec: &Spec) -> Self {
        Self::write_with(tag, &build(spec), |path, bytes| std::fs::write(path, bytes))
            .expect("the fixture dump is written")
    }

    /// [`write`](Self::write) with the bytes and the writer as arguments, so
    /// a test can make the write fail.
    fn write_with(
        tag: &str,
        bytes: &[u8],
        write: impl FnOnce(&std::path::Path, &[u8]) -> std::io::Result<()>,
    ) -> std::io::Result<Self> {
        sweep_stale_fixture_dumps();
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        // Two tests can read the same time.
        let serial = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "{FIXTURE_PREFIX}{tag}-{}-{}-{serial}.dmp",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        // The guard exists before the file does (task FLAKE-ROOT), so a write
        // that fails half-way removes what it created.
        let guard = Self(path);
        write(&guard.0, bytes)?;
        Ok(guard)
    }
}

/// The fixture dumps' name prefix in `TEMP`.
const FIXTURE_PREFIX: &str = "rdex-census-dump-";

/// How old a fixture dump of this prefix must be before any process removes
/// it: older than any run of this suite, so it is one whose process ended
/// without unwinding (killed), which no `Drop` could remove.
const STALE_FIXTURE_DUMP: std::time::Duration = std::time::Duration::from_secs(3600);

/// Remove, once per process, the fixture dumps of killed runs (task
/// FLAKE-ROOT: four complete 50 MB ones from 2026-10-10 were still in
/// `D:\w8t` four days later). A file another run still has open refuses to
/// go, which is fine.
fn sweep_stale_fixture_dumps() {
    static SWEPT: std::sync::Once = std::sync::Once::new();
    SWEPT.call_once(|| sweep_stale_fixture_dumps_in(&std::env::temp_dir()));
}

/// [`sweep_stale_fixture_dumps`] over `dir`, every time it is called.
fn sweep_stale_fixture_dumps_in(dir: &std::path::Path) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let now = std::time::SystemTime::now();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        if !(name.starts_with(FIXTURE_PREFIX) && name.ends_with(".dmp")) {
            continue;
        }
        let stale = entry
            .metadata()
            .and_then(|meta| meta.modified())
            .is_ok_and(|modified| {
                now.duration_since(modified)
                    .is_ok_and(|age| age > STALE_FIXTURE_DUMP)
            });
        if stale {
            let _ = std::fs::remove_file(entry.path());
        }
    }
}

impl DumpFile {
    fn load(&self) -> MinidumpLoader<'static> {
        MinidumpLoader::load(&self.0)
            .map(|loader| loader.with_disk_images(crate::disk_image::DiskImageOptions::searching()))
            .expect("the fixture dump loads")
    }
}

impl Drop for DumpFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// The census of `spec`'s dump, with no heaps and no probe.
fn census_of(tag: &str, spec: &Spec) -> Census {
    let file = DumpFile::write(tag, spec);
    let loader = file.load();
    let heaps = DumpHeaps::from_parts(Vec::new(), Vec::new());
    census_of_dump(&loader, &heaps, &CensusOptions::new()).expect("no probe, so no cancel")
}

/// The x64 witness, mapped and listed: `(base, SizeOfImage)`.
fn with_witness(spec: &mut Spec) -> (u64, u64) {
    let (base, bytes) = mapped(WITNESS_X64);
    let size = bytes.len() as u64;
    spec.modules
        .push((r"C:\nowhere\witness-x64.exe".to_string(), base, size as u32));
    spec.ranges.push((base, bytes));
    (base, size)
}

/// The x86 witness, mapped and listed: `(base, SizeOfImage)`.
fn with_witness_x86(spec: &mut Spec) -> (u64, u64) {
    let (base, bytes) = mapped(WITNESS_X86);
    let size = bytes.len() as u64;
    spec.modules
        .push((r"C:\nowhere\witness-x86.exe".to_string(), base, size as u32));
    spec.ranges.push((base, bytes));
    (base, size)
}

/// Thread 7's 64-bit world: its TEB, a stack `[STACK_LOW, STACK_HIGH)` whose
/// top page is captured (in the memory list and as the thread list's stack
/// descriptor), and a context whose stack pointer is on that page.
const THREAD: u32 = 7;
const TEB: u64 = 0x60_0000;
const STACK_LOW: u64 = 0x50_0000;
const STACK_HIGH: u64 = 0x51_0000;
const SP: u64 = STACK_HIGH - 0x800;

fn thread64(id: u32, teb: u64, rip: u64) -> Thread {
    Thread {
        id,
        teb,
        stack: Some((STACK_HIGH - 0x1000, vec![0u8; 0x1000])),
        context: Some(context64(rip, SP)),
    }
}

/// An x64 dump: the x64 witness, thread 7 with its TEB and its stack's top
/// page.
fn standard() -> (Spec, u64) {
    let mut spec = Spec {
        arch: ARCH_AMD64,
        ..Spec::default()
    };
    let (base, _) = with_witness(&mut spec);
    spec.ranges.push(teb64(TEB, STACK_HIGH, STACK_LOW));
    spec.ranges.push((STACK_HIGH - 0x1000, vec![0u8; 0x1000]));
    spec.threads.push(thread64(THREAD, TEB, base + 0x1000));
    (spec, base)
}

/// The stack's reservation in the memory-info list, ending at `end`: a
/// reserved row at the allocation base, then the committed rows up to `end`
/// (the one holding the stack pointer among them), then a free row.
fn reservation_rows(end: u64) -> Vec<InfoRow> {
    vec![
        (STACK_LOW, STACK_LOW, 0xe000, MEM_RESERVE),
        (
            STACK_LOW + 0xe000,
            STACK_LOW,
            end - (STACK_LOW + 0xe000),
            MEM_COMMIT,
        ),
        (end, 0, 0x1000, MEM_FREE),
    ]
}

/// Every refusal as `code | subject | message`, for a failing assertion.
fn said(census: &Census) -> String {
    census
        .refusals
        .iter()
        .map(|r| format!("{} | {} | {}", r.code, r.subject, r.message))
        .collect::<Vec<_>>()
        .join("\n")
}

/// The `PE0197` message of `width`'s world, or empty when it has none.
fn certificate(census: &Census, bits: u32) -> String {
    census
        .refusals
        .iter()
        .filter(|r| r.code == "PE0197" && r.subject == format!("{bits}-bit lifecycle certificate"))
        .map(|r| r.message.clone())
        .collect()
}

fn subjects<'a>(census: &'a Census, code: &str) -> Vec<&'a str> {
    census
        .refusals
        .iter()
        .filter(|r| r.code == code)
        .map(|r| r.subject.as_str())
        .collect()
}

/// A dump whose one module holds classes and whose one thread is read: the
/// thread's 64-bit world is read and its `StackBase` is confirmed by the
/// thread list's stack descriptor (once), the module's types are closed (no
/// reason they are not), and every type descriptor its complete object
/// locators name is reported, inside the module.
#[test]
fn a_dump_with_classes_reads_its_thread_and_names_its_type_descriptors() {
    let (spec, base) = standard();
    let census = census_of("standard", &spec);
    let all = said(&census);
    assert_eq!(
        census.stack_bases,
        [("stack_base_single_source".to_string(), 1)]
            .into_iter()
            .collect(),
        "{all}"
    );
    assert_eq!(census.types_open, [TypesReason::CodeUnread]);
    assert!(!census.type_descriptors.is_empty());
    for &(width, at) in &census.type_descriptors {
        assert_eq!(width, 8);
        assert!((base..base + 0x9000).contains(&at), "{at:#x}");
    }
    assert!(
        census.type_descriptors.windows(2).all(|w| w[0] < w[1]),
        "ascending, once each: {:?}",
        census.type_descriptors
    );
    for code in ["PE0190", "PE0191", "PE0194"] {
        assert!(subjects(&census, code).is_empty(), "{all}");
    }
    let cert = certificate(&census, 64);
    for absent in [
        "listed more than once",
        "ThreadInfoList names a thread",
        "world was not read",
        "no source independent of the TEB",
        "lists no thread",
    ] {
        assert!(!cert.contains(absent), "{cert}");
    }
}

/// The stack's reservation in the memory-info list confirms the TEB's
/// `StackBase` before the descriptor does: the reservation is read from the
/// row that holds the thread's stack pointer, over the committed rows only.
#[test]
fn the_stack_reservation_confirms_the_stack_base_first() {
    let (mut spec, _) = standard();
    spec.info = Some(reservation_rows(STACK_HIGH));
    let census = census_of("reservation", &spec);
    assert_eq!(
        census.stack_bases,
        [("reservation".to_string(), 1)].into_iter().collect(),
        "{}",
        said(&census)
    );
}

/// A reservation that ends past the TEB's `StackBase` disagrees: the count
/// says so with its delta, the world's certificate names the reason, and a
/// `PE0196` names the thread and both bases. A base that agrees says none of
/// this.
#[test]
fn a_reservation_that_disagrees_with_the_teb_is_said_with_its_delta() {
    let (mut spec, _) = standard();
    spec.info = Some(reservation_rows(STACK_HIGH + 0x2000));
    let census = census_of("disagrees", &spec);
    assert_eq!(
        census.stack_bases,
        [
            ("disagrees".to_string(), 1),
            ("reservation_delta=+0x2000".to_string(), 1)
        ]
        .into_iter()
        .collect(),
        "{}",
        said(&census)
    );
    let base = format!("thread {THREAD} 64-bit stack base");
    let disagreement: Vec<_> = census
        .refusals
        .iter()
        .filter(|r| r.subject == base)
        .collect();
    assert_eq!(disagreement.len(), 1, "{}", said(&census));
    assert_eq!(
        disagreement[0].code,
        crate::diagnostics::CENSUS_LIFECYCLE_UNDECIDED
    );
    assert!(
        disagreement[0].message.contains("the TEB says 0x510000")
            && disagreement[0]
                .message
                .contains("reservation ends at 0x512000")
            && disagreement[0].message.contains("read up to 0x512000"),
        "{}",
        disagreement[0].message
    );
    assert!(
        certificate(&census, 64).contains("is not the end of its stack's reservation"),
        "{}",
        said(&census)
    );

    // No source at all: unproven, said in the certificate, and no PE0196.
    let (mut spec, base) = standard();
    spec.threads = vec![Thread {
        stack: None,
        ..thread64(THREAD, TEB, base + 0x1000)
    }];
    let census = census_of("unproven", &spec);
    assert_eq!(
        census.stack_bases,
        [("unproven".to_string(), 1)].into_iter().collect(),
        "{}",
        said(&census)
    );
    assert!(
        !census.refusals.iter().any(|r| r.subject == base_subject()),
        "{}",
        said(&census)
    );
    assert!(
        certificate(&census, 64).contains("no source independent of the TEB"),
        "{}",
        said(&census)
    );
}

fn base_subject() -> String {
    format!("thread {THREAD} 64-bit stack base")
}

/// A thread whose TEB the dump does not hold is a world the census drops,
/// said by name and width (`PE0191`), and the certificate says a world was
/// not read.
#[test]
fn a_world_whose_teb_is_not_held_is_dropped_by_name() {
    let (mut spec, base) = standard();
    spec.threads = vec![thread64(THREAD, TEB + 0x10_0000, base + 0x1000)];
    let census = census_of("dropped", &spec);
    let dropped: Vec<_> = census
        .refusals
        .iter()
        .filter(|r| r.code == "PE0191")
        .collect();
    assert_eq!(dropped.len(), 1, "{}", said(&census));
    assert_eq!(dropped[0].subject, format!("thread {THREAD} 64-bit stack"));
    assert!(
        dropped[0].message.contains("is not proven")
            && dropped[0]
                .message
                .contains("this world of the thread is not read"),
        "{}",
        dropped[0].message
    );
    assert!(census.stack_bases.is_empty(), "{:?}", census.stack_bases);
    assert!(
        certificate(&census, 64).contains("world was not read"),
        "{}",
        said(&census)
    );
}

/// A thread ID the thread list names twice is said once (`PE0191`, subject
/// `thread N stacks`) and fails the certificate; a dump with no class reads
/// no thread and says nothing about its threads.
#[test]
fn a_thread_listed_twice_is_said_once_and_only_when_a_class_is_known() {
    let (mut spec, base) = standard();
    spec.threads.push(thread64(THREAD, TEB, base + 0x1000));
    let census = census_of("twice", &spec);
    assert_eq!(
        census
            .refusals
            .iter()
            .filter(|r| r.subject == format!("thread {THREAD} stacks"))
            .map(|r| r.code)
            .collect::<Vec<_>>(),
        ["PE0191"],
        "{}",
        said(&census)
    );
    assert!(
        certificate(&census, 64).contains("listed more than once"),
        "{}",
        said(&census)
    );

    // No module: no head, so no world is read and nothing is said of them.
    let mut spec = Spec {
        arch: ARCH_AMD64,
        ..Spec::default()
    };
    spec.ranges.push(teb64(TEB, STACK_HIGH, STACK_LOW));
    spec.threads.push(thread64(THREAD, TEB, 0x1000));
    spec.threads.push(thread64(THREAD, TEB, 0x1000));
    let census = census_of("twice-no-class", &spec);
    assert!(
        !census.refusals.iter().any(|r| r.code == "PE0191"),
        "{}",
        said(&census)
    );
    assert!(census.stack_bases.is_empty());
}

/// The thread-info list naming a thread the thread list lacks fails the
/// certificate by that reason; one naming only listed threads does not.
#[test]
fn a_thread_only_the_thread_info_list_names_is_a_missing_thread() {
    let (mut spec, _) = standard();
    spec.thread_info = Some(vec![THREAD, THREAD + 2]);
    let census = census_of("missing", &spec);
    assert!(
        certificate(&census, 64).contains("ThreadInfoList names a thread"),
        "{}",
        said(&census)
    );

    let (mut spec, _) = standard();
    spec.thread_info = Some(vec![THREAD]);
    let census = census_of("not-missing", &spec);
    assert!(
        !certificate(&census, 64).contains("ThreadInfoList names a thread"),
        "{}",
        said(&census)
    );
}

/// An ARM64 dump with classes reads no stack and says so for every thread
/// at once; one with no class says nothing.
#[test]
fn a_dump_of_another_architecture_reads_no_stack_and_says_so() {
    let (mut spec, _) = standard();
    spec.arch = ARCH_ARM64;
    let census = census_of("arm64", &spec);
    let every: Vec<_> = census
        .refusals
        .iter()
        .filter(|r| r.subject == "every thread's stack")
        .collect();
    assert_eq!(every.len(), 1, "{}", said(&census));
    assert_eq!(every[0].code, "PE0191");
    assert!(every[0].message.contains("Arm64"), "{}", every[0].message);
    assert!(census.stack_bases.is_empty());

    let mut spec = Spec {
        arch: ARCH_ARM64,
        ..Spec::default()
    };
    spec.ranges.push(teb64(TEB, STACK_HIGH, STACK_LOW));
    spec.threads.push(thread64(THREAD, TEB, 0x1000));
    let census = census_of("arm64-no-class", &spec);
    assert!(
        !census
            .refusals
            .iter()
            .any(|r| r.subject == "every thread's stack"),
        "{}",
        said(&census)
    );
}

/// A 32-bit dump whose module holds classes reads its 32-bit world: the
/// census keeps the heads of both pointer widths.
#[test]
fn a_32_bit_dump_with_classes_reads_its_32_bit_world() {
    let mut spec = Spec {
        arch: ARCH_X86,
        ..Spec::default()
    };
    let (base, _) = with_witness_x86(&mut spec);
    let teb = 0x7ffd_e000u32;
    spec.ranges
        .push(teb32(teb, STACK_HIGH as u32, STACK_LOW as u32));
    spec.ranges.push((STACK_HIGH - 0x1000, vec![0u8; 0x1000]));
    spec.threads.push(Thread {
        id: THREAD,
        teb: u64::from(teb),
        stack: Some((STACK_HIGH - 0x1000, vec![0u8; 0x1000])),
        context: Some(context32((base + 0x1000) as u32, SP as u32)),
    });
    let census = census_of("x86", &spec);
    assert!(
        census.type_descriptors.iter().all(|&(w, _)| w == 4) && !census.type_descriptors.is_empty(),
        "{:?}",
        census.type_descriptors
    );
    assert_eq!(
        census.stack_bases,
        [("stack_base_single_source".to_string(), 1)]
            .into_iter()
            .collect(),
        "{}",
        said(&census)
    );
}

/// A probe that answers `true` cancels the census of a dump.
#[test]
fn a_probe_that_answers_true_cancels_the_census_of_a_dump() {
    let (spec, _) = standard();
    let file = DumpFile::write("cancel", &spec);
    let loader = file.load();
    let heaps = DumpHeaps::from_parts(Vec::new(), Vec::new());
    let probe: crate::cancel::CancelProbe = std::sync::Arc::new(|| true);
    let options = CensusOptions::new().with_cancel(probe);
    assert!(options.cancel().is_some());
    assert!(census_of_dump(&loader, &heaps, &options).is_err());
    assert!(CensusOptions::new().cancel().is_none());
}

/// Task X86-REVIEWFIX (adversarial review Medium 1): each module's function
/// map is built under the census's x86 discovery setting, with its probe;
/// discovery is on unless asked. The 32-bit dump's census runs under the
/// opt-out.
#[test]
fn each_modules_function_map_honours_the_censuss_x86_opt_out() {
    let plain = CensusOptions::new();
    assert!(plain.x86_discovery() && plain.function_map_options().x86_discovery());
    let probe: crate::cancel::CancelProbe = std::sync::Arc::new(|| false);
    let off = CensusOptions::new()
        .with_cancel(probe)
        .without_x86_discovery();
    let maps = off.function_map_options();
    assert!(!off.x86_discovery() && !maps.x86_discovery());
    assert!(maps.cancel().is_some(), "the probe reaches the map");
    let mut spec = Spec {
        arch: ARCH_X86,
        ..Spec::default()
    };
    with_witness_x86(&mut spec);
    let file = DumpFile::write("x86-optout", &spec);
    let loader = file.load();
    let heaps = DumpHeaps::from_parts(Vec::new(), Vec::new());
    assert!(census_of_dump(&loader, &heaps, &off).is_ok());
    // Review LOW-2: the census's module map really is built under the
    // setting. The probe is asked through each module's map build, and x86
    // discovery asks it more than the opt-out's descent does, so the
    // opted-out census asks fewer times.
    let asks = |opt_out: bool| {
        let count = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
        let seen = count.clone();
        let probe: crate::cancel::CancelProbe = std::sync::Arc::new(move || {
            seen.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            false
        });
        let mut options = CensusOptions::new().with_cancel(probe);
        if opt_out {
            options = options.without_x86_discovery();
        }
        census_of_dump(&loader, &heaps, &options).expect("never cancelled");
        count.load(std::sync::atomic::Ordering::Relaxed)
    };
    let (on, opted) = (asks(false), asks(true));
    assert!(
        opted < on,
        "the opted-out census asked {opted} times, the default {on}: the module map ignored the setting"
    );
}

/// Task CANCEL-COLD-GAPS: each module's disk-image search is made under the
/// census's probe. It ran without asking, on the first question about the
/// module's outcome, and reading and loading `msedge.dll`'s file held the
/// probe unasked for 280–470 ms. The dump captures the witness whole, so the
/// file changes nothing the census reads: the asks a found file adds are
/// the search's own, per chunk of the file read and around its load.
#[test]
fn the_census_searches_each_modules_file_under_its_probe() {
    let dir = std::env::temp_dir().join(format!(
        "rdex-census-search-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos())
    ));
    std::fs::create_dir_all(&dir).expect("a scratch directory");
    let stamp = PeImage::load(WITNESS_X64)
        .expect("the witness loads")
        .time_date_stamp();
    let found = dir.join("witness.exe");
    std::fs::write(&found, WITNESS_X64).expect("the file is written");
    let mut asks = Vec::new();
    for (tag, path) in [("found", found.clone()), ("absent", dir.join("absent.exe"))] {
        let (mut spec, base) = standard();
        spec.modules[0].0 = path.to_string_lossy().into_owned();
        spec.stamps.insert(base, stamp);
        let file = DumpFile::write(tag, &spec);
        let loader = file.load();
        let heaps = DumpHeaps::from_parts(Vec::new(), Vec::new());
        let asked = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let seen = asked.clone();
        let probe: crate::cancel::CancelProbe = std::sync::Arc::new(move || {
            seen.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            false
        });
        census_of_dump(&loader, &heaps, &CensusOptions::new().with_cancel(probe))
            .expect("a probe that never says true does not cancel");
        asks.push(asked.load(std::sync::atomic::Ordering::Relaxed));
    }
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        asks[0] > asks[1],
        "the census asked {} times with the module's file found and {} times with none: the file's search and load ran without asking",
        asks[0],
        asks[1]
    );
}

/// A mapped x64 image with no class, no import and no export, its three
/// pages captured whole: analysed, a frame boundary, and nothing open about
/// it.
fn plain_image(base: u64) -> Vec<u8> {
    let mut image = vec![0u8; 0x3000];
    image[..2].copy_from_slice(b"MZ");
    image[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
    let pe = 0x80;
    image[pe..pe + 4].copy_from_slice(b"PE\0\0");
    let coff = pe + 4;
    image[coff..coff + 2].copy_from_slice(&0x8664u16.to_le_bytes());
    image[coff + 2..coff + 4].copy_from_slice(&2u16.to_le_bytes());
    image[coff + 16..coff + 18].copy_from_slice(&0xf0u16.to_le_bytes());
    image[coff + 18..coff + 20].copy_from_slice(&0x2022u16.to_le_bytes());
    let opt = coff + 20;
    image[opt..opt + 2].copy_from_slice(&0x20bu16.to_le_bytes());
    image[opt + 24..opt + 32].copy_from_slice(&base.to_le_bytes());
    image[opt + 32..opt + 36].copy_from_slice(&0x1000u32.to_le_bytes());
    image[opt + 36..opt + 40].copy_from_slice(&0x200u32.to_le_bytes());
    image[opt + 56..opt + 60].copy_from_slice(&0x3000u32.to_le_bytes());
    image[opt + 60..opt + 64].copy_from_slice(&0x400u32.to_le_bytes());
    image[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes());
    let sections = opt + 0xf0;
    for (index, (name, va, characteristics)) in [
        (b".text\0\0\0", 0x1000u32, 0x6000_0020u32),
        (b".data\0\0\0", 0x2000, 0xc000_0040),
    ]
    .into_iter()
    .enumerate()
    {
        let at = sections + index * 40;
        image[at..at + 8].copy_from_slice(name);
        image[at + 8..at + 12].copy_from_slice(&0x1000u32.to_le_bytes());
        image[at + 12..at + 16].copy_from_slice(&va.to_le_bytes());
        image[at + 16..at + 20].copy_from_slice(&0x200u32.to_le_bytes());
        image[at + 20..at + 24].copy_from_slice(&(0x400 + index as u32 * 0x200).to_le_bytes());
        image[at + 36..at + 40].copy_from_slice(&characteristics.to_le_bytes());
    }
    image
}

/// A module with no class and no import is a frame boundary whose imports
/// are established: it opens nothing (`imports_head` is not said).
#[test]
fn a_module_with_no_class_and_no_import_opens_nothing() {
    let (mut spec, _) = standard();
    let plain = 0x7ff6_0000_0000u64;
    spec.modules
        .push((r"C:\nowhere\plain.dll".to_string(), plain, 0x3000));
    spec.ranges.push((plain, plain_image(plain)));
    let census = census_of("plain", &spec);
    assert_eq!(
        census.types_open,
        [TypesReason::CodeUnread],
        "{}",
        said(&census)
    );
    let _ = TypesReason::ImportsHead;
}

/// More module records than the ceilings let the census analyse: the ones
/// it cuts are named, at most sixteen, then `and N more`, with the count of
/// records; the cut modules are why the types are open. Each record here
/// declares a gibibyte (the per-image cap), so four fill the byte ceiling.
#[test]
fn the_modules_the_ceiling_cuts_are_named_and_counted() {
    let gib = 0x4000_0000u32;
    let records = |n: u64| -> Spec {
        let mut spec = Spec {
            arch: ARCH_AMD64,
            ..Spec::default()
        };
        for i in 0..n {
            spec.modules.push((
                format!(r"C:\nowhere\m{i:02}.dll"),
                0x100_0000_0000 + i * 0x1_0000_0000,
                gib,
            ));
        }
        spec
    };
    let cut = |census: &Census| -> String {
        let said: Vec<_> = census
            .refusals
            .iter()
            .filter(|r| r.subject == "modules analysed")
            .collect();
        assert_eq!(said.len(), 1, "{}", self::said(census));
        assert_eq!(said[0].code, "PE0194");
        said[0].message.clone()
    };

    // 22 records: four analysed, eighteen cut — sixteen named, two more.
    let census = census_of("cut22", &records(22));
    let message = cut(&census);
    assert!(
        message.contains("18 of the dump's 22 module records"),
        "{message}"
    );
    assert!(
        message.ends_with(r"C:\nowhere\m19.dll and 2 more"),
        "{message}"
    );
    assert!(
        message.contains(r"not analysed: C:\nowhere\m04.dll, "),
        "{message}"
    );
    assert!(
        census.types_open.contains(&TypesReason::ModulesCut),
        "{:?}",
        census.types_open
    );

    // 20 records: sixteen cut, every one named, no "more".
    let census = census_of("cut20", &records(20));
    let message = cut(&census);
    assert!(
        message.contains("16 of the dump's 20 module records"),
        "{message}"
    );
    assert!(message.ends_with(r"C:\nowhere\m19.dll"), "{message}");

    // 4 records: all analysed, nothing cut, nothing said.
    let census = census_of("cut4", &records(4));
    assert!(
        !census
            .refusals
            .iter()
            .any(|r| r.subject == "modules analysed"),
        "{}",
        said(&census)
    );
    assert!(
        !census.types_open.contains(&TypesReason::ModulesCut),
        "{:?}",
        census.types_open
    );
}

/// The stack reservation is read from a memory-info list of up to
/// [`MAX_MEMORY_INFO_ROWS`](crate::limits::MAX_MEMORY_INFO_ROWS) rows, and
/// not from a longer one: at the ceiling the reservation confirms the
/// `StackBase`; one row past it the list is refused, so the descriptor
/// that repeats the TEB is one source.
#[test]
fn the_stack_reservation_is_read_up_to_the_memory_info_ceiling_and_no_further() {
    let max = crate::limits::MAX_MEMORY_INFO_ROWS;
    let with_rows = |n: usize| -> Spec {
        let (mut spec, _) = standard();
        let mut rows = reservation_rows(STACK_HIGH);
        let mut at = 0x10_0000_0000u64;
        while rows.len() < n {
            rows.push((at, 0, 0x1000, MEM_FREE));
            at += 0x1000;
        }
        spec.info = Some(rows);
        spec
    };
    let census = census_of("info-max", &with_rows(max));
    assert_eq!(
        census.stack_bases,
        [("reservation".to_string(), 1)].into_iter().collect()
    );
    let census = census_of("info-past", &with_rows(max + 1));
    assert_eq!(
        census.stack_bases,
        [("stack_base_single_source".to_string(), 1)]
            .into_iter()
            .collect()
    );
}

/// What the dump holds at a record's base, case by case: a PE32 and a
/// PE32+ header each with no directory, with the export directory and with
/// the exception directory; an optional-header magic that is neither; a
/// DOS header cut short by the end of what is captured, one that is not
/// `MZ`, a PE signature cut short or wrong, and an `e_lfanew` past the end
/// of the address space.
#[test]
fn a_records_evidence_reads_each_header_field_it_names() {
    use super::super::dump::{ModuleEvidence, evidence_of};
    use remu64::memory::Permission;
    const BASE: u64 = 0x50_0000;
    let at = |bytes: &[u8], base: u64| -> OwnedMemory {
        let mut memory: OwnedMemory = OwnedMemory::new();
        let page = base & !0xfff;
        let end = (base + bytes.len() as u64).next_multiple_of(0x1000);
        memory
            .map(page, (end - page) as usize, Permission::ALL)
            .unwrap();
        memory.write(base, bytes).unwrap();
        memory
    };
    let header = |magic: u16, directory: Option<usize>| -> Vec<u8> {
        let mut b = vec![0u8; 0x1000];
        b[0] = b'M';
        b[1] = b'Z';
        b[0x3c] = 0x40;
        b[0x40..0x44].copy_from_slice(b"PE\0\0");
        b[0x58..0x5a].copy_from_slice(&magic.to_le_bytes());
        if let Some(index) = directory {
            let directories = if magic == 0x10b { 0x60 } else { 0x70 };
            let size = 0x40 + 0x18 + directories + index * 8 + 4;
            b[size..size + 4].copy_from_slice(&0x100u32.to_le_bytes());
        }
        b
    };
    let of = |bytes: &[u8]| evidence_of(&at(bytes, BASE), BASE);
    for magic in [0x10bu16, 0x20b] {
        assert_eq!(
            of(&header(magic, None)),
            ModuleEvidence::Headers,
            "{magic:#x}"
        );
        assert_eq!(
            of(&header(magic, Some(0))),
            ModuleEvidence::Directories,
            "{magic:#x}: exports"
        );
        assert_eq!(
            of(&header(magic, Some(3))),
            ModuleEvidence::Directories,
            "{magic:#x}: exceptions"
        );
        for index in [1, 2, 4] {
            assert_eq!(
                of(&header(magic, Some(index))),
                ModuleEvidence::Headers,
                "{magic:#x}: directory {index} says nothing"
            );
        }
    }
    // A PE32 header's export directory read at the PE32+ offset (or the
    // other way) is another field: each width reads its own.
    let mut pe32_exports_at_pe64 = header(0x10b, None);
    pe32_exports_at_pe64[0x40 + 0x18 + 0x70 + 4] = 1;
    assert_eq!(of(&pe32_exports_at_pe64), ModuleEvidence::Headers);
    let mut pe64_exports_at_pe32 = header(0x20b, None);
    pe64_exports_at_pe32[0x40 + 0x18 + 0x60 + 4] = 1;
    assert_eq!(of(&pe64_exports_at_pe32), ModuleEvidence::Headers);
    // Neither magic: a PE, and nothing more is read.
    assert_eq!(of(&header(0x107, Some(0))), ModuleEvidence::Headers);

    // `MZ` with only 0x20 bytes captured before the end of what is held.
    let mut short = vec![0u8; 0x20];
    short[0] = b'M';
    short[1] = b'Z';
    let edge = BASE + 0x1000 - 0x20;
    assert_eq!(evidence_of(&at(&short, edge), edge), ModuleEvidence::Mapped);
    // A full DOS header whose magic is `MX`, or `XZ`, in front of a PE.
    for (first, second) in [(b'M', b'X'), (b'X', b'Z')] {
        let mut broken = header(0x20b, Some(3));
        broken[0] = first;
        broken[1] = second;
        assert_eq!(of(&broken), ModuleEvidence::Mapped);
    }
    // A PE signature with too few bytes behind it, and a wrong one.
    let mut cut = header(0x20b, Some(3));
    cut[0x3c..0x40].copy_from_slice(&(0x1000u32 - 0x19).to_le_bytes());
    cut[0x1000 - 0x19..0x1000 - 0x15].copy_from_slice(b"PE\0\0");
    assert_eq!(of(&cut), ModuleEvidence::Mapped);
    // Exactly the signature, the COFF header and the magic: a PE.
    let mut just = header(0x20b, None);
    just[0x3c..0x40].copy_from_slice(&(0x1000u32 - 0x1a).to_le_bytes());
    just[0x1000 - 0x1a..0x1000 - 0x16].copy_from_slice(b"PE\0\0");
    just[0x1000 - 2..].copy_from_slice(&0x20bu16.to_le_bytes());
    assert_eq!(of(&just), ModuleEvidence::Headers);
    let mut wrong = header(0x20b, Some(3));
    wrong[0x42] = b'X';
    assert_eq!(of(&wrong), ModuleEvidence::Mapped);
    // `e_lfanew` that carries the address past the top of the space.
    let top = u64::MAX - 0x1fff;
    let mut over = header(0x20b, Some(3));
    over[0x3c..0x40].copy_from_slice(&u32::MAX.to_le_bytes());
    let mut memory: OwnedMemory = OwnedMemory::new();
    memory.map(top, 0x1000, Permission::ALL).unwrap();
    memory.write(top, &over).unwrap();
    assert_eq!(evidence_of(&memory, top), ModuleEvidence::Mapped);
}

/// The x64 witness with `[lo, hi)` of its image (RVAs) not captured.
fn standard_without(lo: usize, hi: usize) -> (Spec, u64) {
    let (mut spec, base) = standard();
    let whole = std::mem::take(&mut spec.ranges[0].1);
    spec.ranges[0].1 = whole[..lo].to_vec();
    spec.ranges.push((base + hi as u64, whole[hi..].to_vec()));
    (spec, base)
}

fn types_refusals(census: &Census) -> Vec<String> {
    census
        .refusals
        .iter()
        .filter(|r| r.code == "PE0190")
        .map(|r| r.message.clone())
        .collect()
}

/// A section the type scan reads that neither the dump nor a file supplies
/// is named with how much of it is missing: with classes still found
/// (`.pdata`), the types are "recovered in part only"; with none found
/// (`.data`, where the type descriptors are), "not recovered". Either way
/// the types are open, and the refusal says what the file search found.
#[test]
fn a_scanned_section_neither_the_dump_nor_a_file_holds_is_named() {
    // .pdata [0x7000, 0x8000): classes found, recovered in part.
    let (spec, _) = standard_without(0x7000, 0x8000);
    let census = census_of("no-pdata", &spec);
    let said = types_refusals(&census);
    assert_eq!(said.len(), 1, "{}", self::said(&census));
    assert!(
        said[0].starts_with("its types are recovered in part only: the type scan read no bytes in `.pdata` (0x1000 of 0x1000 bytes)"),
        "{}",
        said[0]
    );
    assert!(said[0].contains("; no file matched it ("), "{}", said[0]);
    assert!(!census.type_descriptors.is_empty());
    assert_eq!(
        census.types_open,
        [TypesReason::TypesPartial, TypesReason::CodeUnread]
    );

    // Half of .rdata's last page range: [0x5000, 0x6000) of [0x3000, 0x6000).
    let (spec, _) = standard_without(0x5000, 0x6000);
    let census = census_of("no-rdata-tail", &spec);
    let said = types_refusals(&census);
    assert!(
        said.iter()
            .any(|m| m.contains("`.rdata` (0x1000 of 0x3000 bytes)")),
        "{}",
        self::said(&census)
    );

    // .data [0x6000, 0x7000): no class found, not recovered.
    let (spec, _) = standard_without(0x6000, 0x7000);
    let census = census_of("no-data", &spec);
    let said = types_refusals(&census);
    assert_eq!(said.len(), 1, "{}", self::said(&census));
    assert!(
        said[0].starts_with("its types were not recovered, so no object of its classes is reported: the type scan read no bytes in `.data` (0x1000 of 0x1000 bytes)"),
        "{}",
        said[0]
    );
    assert!(census.type_descriptors.is_empty());
    assert_eq!(
        census.types_open,
        [TypesReason::TypesPartial, TypesReason::CodeUnread]
    );
}

/// What the file search found is in the refusal's words: the module's file
/// (identity checked) when one matches the record, the refusal when the
/// file at the recorded path is not the module.
#[test]
fn the_refusal_says_what_the_file_search_found() {
    let dir = std::env::temp_dir().join(format!(
        "rdex-census-disk-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos())
    ));
    std::fs::create_dir_all(&dir).expect("a scratch directory");
    let stamp = PeImage::load(WITNESS_X64)
        .expect("the witness loads")
        .time_date_stamp();
    let mut outcomes = Vec::new();
    for (name, content) in [
        ("good.exe", WITNESS_X64.to_vec()),
        ("bad.exe", b"not an image".to_vec()),
    ] {
        let path = dir.join(name);
        std::fs::write(&path, &content).expect("the file is written");
        let (mut spec, base) = standard_without(0x6000, 0x7000);
        spec.modules[0].0 = path.to_string_lossy().into_owned();
        spec.stamps.insert(base, stamp);
        let census = census_of(name, &spec);
        let said = types_refusals(&census);
        assert_eq!(said.len(), 1, "{}", self::said(&census));
        outcomes.push((path, said[0].clone()));
    }
    let _ = std::fs::remove_dir_all(&dir);
    let (good, message) = &outcomes[0];
    assert!(
        message.ends_with(&format!(
            "; its file {} (identity checked: {:?}) served the read-only sections",
            good.display(),
            crate::minidump_modules::IdentityCheck::NoRsdsInDump
        )),
        "{message}"
    );
    let (_, message) = &outcomes[1];
    assert!(
        message.contains("; its file was refused: ") && message.contains("not a PE image"),
        "{message}"
    );
}

/// The census's records pair a stream entry with the set's `Listed` member
/// of the same base **and** size, wherever it stands among the members at
/// that base, and once: a stream entry whose size the set does not hold as
/// listed adds nothing, a second listing of one module adds nothing, and the
/// members not paired keep their own labels.
#[test]
fn a_stream_entry_pairs_with_the_listed_member_of_its_base_and_size_once() {
    use crate::minidump_modules::{
        HeaderLayout, HeaderVerdict, ModuleCapture, ModuleExtent, ModuleName, ModuleNameSource,
        ModuleProvenance, ModuleSet, SetModule,
    };
    let member =
        |base: u64, size: u64, provenance: ModuleProvenance, name: Option<&str>| SetModule {
            base,
            size,
            header_verdict: match &provenance {
                ModuleProvenance::HeaderSweep { .. } => HeaderVerdict::Executable,
                ModuleProvenance::MappedImageRegion { .. } => HeaderVerdict::MemoryManager,
                _ => HeaderVerdict::Undecided,
            },
            provenance,
            name: name.map(|text| ModuleName {
                text: text.to_string(),
                source: ModuleNameSource::ModuleList,
            }),
            other_names: Vec::new(),
            extent: ModuleExtent {
                claimed: size,
                header: None,
                allocation: None,
                typed: None,
            },
            bytes: ModuleCapture {
                captured: 0,
                header: false,
            },
        };
    let sweep = ModuleProvenance::HeaderSweep {
        section_count: 1,
        layout: HeaderLayout::Mapped,
    };
    let set = ModuleSet {
        modules: vec![
            member(
                0x1000_0000,
                0x1000,
                ModuleProvenance::Listed,
                Some("first.dll"),
            ),
            member(0x2000_0000, 0x1000, sweep.clone(), Some("swept.dll")),
            member(0x2000_0000, 0x2000, ModuleProvenance::Listed, Some("b.dll")),
            member(0x3000_0000, 0x3000, ModuleProvenance::Listed, Some("c.dll")),
        ],
        ..ModuleSet::default()
    };
    let listed = vec![
        (r"C:\w\b.dll".to_string(), 0x2000_0000, 0x2000),
        (r"C:\w\b-again.dll".to_string(), 0x2000_0000, 0x2000),
        (r"C:\w\c-other-size.dll".to_string(), 0x3000_0000, 0x4000),
        (r"C:\w\swept-size.dll".to_string(), 0x2000_0000, 0x1000),
    ];
    let selected = super::super::dump::set_records(&listed, &set);
    let got: Vec<(String, u64, u64)> = selected
        .records
        .iter()
        .map(|member| (member.path.clone(), member.base, member.size))
        .collect();
    assert_eq!(
        got,
        [
            (r"C:\w\b.dll".to_string(), 0x2000_0000, 0x2000),
            ("first.dll".to_string(), 0x1000_0000, 0x1000),
            ("swept.dll".to_string(), 0x2000_0000, 0x1000),
            ("c.dll".to_string(), 0x3000_0000, 0x3000),
        ]
    );
    assert!(selected.unread.is_empty(), "{:?}", selected.unread);
}

/// S3, through each door's real input: a WOW64 dump whose presented (64-bit)
/// world lists one image whose `MEM_IMAGE` rows each name their own base — no
/// `AllocationBase` recorded for it — and whose other (32-bit) world's `Ldr`
/// lists two images whose rows record it. Judged on the presented world
/// alone the writer records the field for no image (`PE0231`, no `PE0232`);
/// judged on both worlds' headers it records it for two of three, so the one
/// image is the inconsistency (`PE0232`). The hidden-module door must reach
/// the 32-bit `Ldr` bases itself (`hidden_under`); the module set already
/// did.
#[test]
fn both_doors_judge_allocation_bases_with_the_other_worlds_ldr_images() {
    const MEM_IMAGE: u32 = 0x100_0000;
    const PEB64: u64 = 0x71_0000;
    const PEB32: u64 = 0x70_0000;
    const LDR32: u64 = PEB32 + 0x100;
    let others = [0x3000_0000u64, 0x3010_0000];
    let entries = [PEB32 + 0x200, PEB32 + 0x300];

    let (mut spec, _) = standard();
    let (presented, presented_size) = (spec.modules[0].1, u64::from(spec.modules[0].2));
    // The TEB64 names its PEB; the TEB32 sits 0x2000 above it and names
    // itself and the PEB32.
    let teb64_page = &mut spec
        .ranges
        .iter_mut()
        .find(|(start, _)| *start == TEB)
        .expect("standard() captures the TEB64")
        .1;
    teb64_page[0x60..0x68].copy_from_slice(&PEB64.to_le_bytes());
    let (teb32_at, mut teb32_page) = teb32(
        u32::try_from(TEB + 0x2000).expect("a low TEB"),
        0x40_0000,
        0x3f_0000,
    );
    teb32_page[0x30..0x34].copy_from_slice(&(PEB32 as u32).to_le_bytes());
    spec.ranges.push((teb32_at, teb32_page));

    // PEB32.Ldr, its three heads, and two entries on InLoadOrder; the other
    // two lists empty (each head naming itself).
    let mut peb = vec![0u8; 0x1000];
    let at = |a: u64| usize::try_from(a - PEB32).expect("in the page");
    let put32 = |page: &mut Vec<u8>, a: u64, v: u64| {
        page[at(a)..at(a) + 4].copy_from_slice(&(v as u32).to_le_bytes());
    };
    put32(&mut peb, PEB32 + 0x0c, LDR32);
    let load_head = LDR32 + 0x0c;
    put32(&mut peb, load_head, entries[0]);
    put32(&mut peb, load_head + 4, entries[1]);
    for head in [LDR32 + 0x14, LDR32 + 0x1c] {
        put32(&mut peb, head, head);
        put32(&mut peb, head + 4, head);
    }
    put32(&mut peb, entries[0], entries[1]);
    put32(&mut peb, entries[0] + 4, load_head);
    put32(&mut peb, entries[1], load_head);
    put32(&mut peb, entries[1] + 4, entries[0]);
    // The x86 witness's header page at each 32-bit base: SizeOfImage from it.
    let (_, x86) = mapped(WITNESS_X86);
    let x86_size = x86.len() as u64;
    for (&entry, &base) in entries.iter().zip(&others) {
        put32(&mut peb, entry + 0x18, base);
        put32(&mut peb, entry + 0x20, x86_size);
        spec.ranges.push((base, x86[..0x1000].to_vec()));
    }
    spec.ranges.push((PEB32, peb));

    // The presented image's rows each name their own base; the 32-bit
    // images' rows name theirs.
    let mut rows = vec![
        (presented, presented, 0x1000, MEM_COMMIT),
        (
            presented + 0x1000,
            presented + 0x1000,
            presented_size - 0x1000,
            MEM_COMMIT,
        ),
    ];
    for &base in &others {
        rows.push((base, base, x86_size, MEM_COMMIT));
    }
    for row in &rows {
        spec.kinds.insert(row.0, MEM_IMAGE);
    }
    rows.sort_unstable();
    spec.info = Some(rows);

    let file = DumpFile::write("wow64-witness", &spec);
    // A 64-bit writer's dump of a WOW64 process: read as the x86-64 process
    // it describes, the presented world 64-bit and the other one 32-bit.
    let loader = MinidumpLoader::load_native_view_of_wow64(&file.0)
        .map(|loader| loader.with_disk_images(crate::disk_image::DiskImageOptions::searching()))
        .expect("the fixture dump loads as its native view");
    let (_, hidden) = loader
        .hidden_modules_with_diagnostics()
        .expect("the lenient door answers");
    let set = loader.module_set().expect("the module set answers");
    for (door, diagnostics) in [("hidden", &hidden), ("set", &set.diagnostics)] {
        let unrecorded = diagnostics.by_code("PE0231");
        assert_eq!(unrecorded.len(), 1, "{door}: {diagnostics}");
        assert!(
            unrecorded[0].message.contains("in 1 of the 3 images"),
            "{door}: the 32-bit Ldr images are judged too: {}",
            unrecorded[0].message
        );
        let inconsistent = diagnostics.by_code("PE0232");
        assert_eq!(
            inconsistent.len(),
            1,
            "{door}: two of three record the field, so the one is inconsistent: {diagnostics}"
        );
        assert!(
            inconsistent[0]
                .message
                .contains(&format!("and not for 1 ({presented:#x}).")),
            "{door}: {}",
            inconsistent[0].message
        );
    }
}

/// S4, the module set's door: a page-aligned header 0x1000 into a `MEM_IMAGE`
/// run that no header starts — an image region whose extent nothing proves —
/// is not its own member and not dropped in silence: one `PE0230` names it
/// and the run it sits in. The hidden-module door's twin is
/// `an_off_granule_header_in_an_unproven_image_run_is_named`.
#[test]
fn the_module_set_names_an_off_granule_header_inside_an_unproven_image_run() {
    const MEM_IMAGE: u32 = 0x100_0000;
    let run = 0x2000_0000u64;
    let header = run + 0x1000;
    let (mut spec, _) = standard();
    let (_, x86) = mapped(WITNESS_X86);
    spec.ranges.push((header, x86[..0x1000].to_vec()));
    // A run below, of its own allocation and apart from this one: the note
    // names the run the header is inside, not the first run below it.
    let below = 0x1f00_0000u64;
    spec.info = Some(vec![
        (below, below, 0x2000, MEM_COMMIT),
        (run, run, 0x8000, MEM_COMMIT),
    ]);
    spec.kinds.insert(below, MEM_IMAGE);
    spec.kinds.insert(run, MEM_IMAGE);
    let file = DumpFile::write("off-granule-in-run", &spec);
    let set = file.load().module_set().expect("the module set answers");
    assert!(
        set.modules.iter().all(|module| module.base != header),
        "the header is inside the run, not a member of its own"
    );
    let named: Vec<_> = set
        .diagnostics
        .by_code("PE0230")
        .into_iter()
        .filter(|entry| entry.subject == format!("{header:#x}"))
        .collect();
    assert_eq!(named.len(), 1, "{}", set.diagnostics);
    assert!(
        named[0].message.contains(&format!(
            "inside the MEM_IMAGE run at {run:#x}, whose extent is not proven"
        )),
        "{}",
        named[0].message
    );
}

/// S5, the module set's wiring of `HeaderVerdict` (`module_set()`, not
/// `header_verdict` alone): a listed image whose one `MEM_IMAGE` row records
/// its own allocation is the memory manager's; a swept header in private
/// memory whose own row is executable is decided by that row; the same
/// header in a read-write row is undecided.
#[test]
fn the_module_set_carries_each_members_header_verdict() {
    use crate::minidump_modules::{HeaderVerdict, ModuleProvenance};
    const MEM_IMAGE: u32 = 0x100_0000;
    const PAGE_EXECUTE_READ: u32 = 0x20;
    let swept = 0x3000_0000u64;
    let quiet = 0x3010_0000u64;
    // A read-write header page whose allocation has an executable row: the
    // allocation alone decides it.
    let split = 0x3020_0000u64;
    let (mut spec, base) = standard();
    let size = u64::from(spec.modules[0].2);
    let (_, x86) = mapped(WITNESS_X86);
    spec.ranges.push((swept, x86[..0x1000].to_vec()));
    spec.ranges.push((quiet, x86[..0x1000].to_vec()));
    spec.ranges.push((split, x86[..0x1000].to_vec()));
    spec.info = Some(vec![
        (base, base, size, MEM_COMMIT),
        (swept, swept, 0x1000, MEM_COMMIT),
        (quiet, quiet, 0x1000, MEM_COMMIT),
        (split, split, 0x1000, MEM_COMMIT),
        (split + 0x1000, split, 0x1000, MEM_COMMIT),
    ]);
    spec.kinds.insert(base, MEM_IMAGE);
    spec.protections.insert(swept, PAGE_EXECUTE_READ);
    spec.protections.insert(split + 0x1000, PAGE_EXECUTE_READ);
    let file = DumpFile::write("header-verdicts", &spec);
    let set = file.load().module_set().expect("the module set answers");
    let member = |at: u64| {
        set.modules
            .iter()
            .find(|module| module.base == at)
            .unwrap_or_else(|| panic!("{at:#x} is a member: {:#?}", set.modules))
    };
    assert_eq!(member(base).provenance, ModuleProvenance::Listed);
    assert_eq!(
        member(base).header_verdict,
        HeaderVerdict::MemoryManager,
        "{}",
        set.diagnostics
    );
    assert!(matches!(
        member(swept).provenance,
        ModuleProvenance::HeaderSweep { .. }
    ));
    assert_eq!(member(swept).header_verdict, HeaderVerdict::Executable);
    assert!(matches!(
        member(quiet).provenance,
        ModuleProvenance::HeaderSweep { .. }
    ));
    assert_eq!(member(quiet).header_verdict, HeaderVerdict::Undecided);
    assert!(matches!(
        member(split).provenance,
        ModuleProvenance::HeaderSweep { .. }
    ));
    assert_eq!(
        member(split).header_verdict,
        HeaderVerdict::Executable,
        "its own row is read-write; its allocation's next row is executable"
    );
}

/// S8 (a): every thread's 32-bit context out of a 64-bit dump is read through
/// one memory view per `contexts_of_width` call, not one per thread.
#[test]
fn the_contexts_of_a_width_build_one_memory_view_per_call() {
    use crate::minidump_loader::VIEWS_BUILT;
    use crate::teb_worlds::TebWidth;
    let (mut spec, base) = standard();
    for id in 8..12 {
        spec.threads.push(thread64(id, TEB, base + 0x1000));
    }
    let file = DumpFile::write("one-view", &spec);
    let loader = file.load();
    let before = VIEWS_BUILT.with(std::cell::Cell::get);
    let contexts = loader.contexts_of_width(TebWidth::Bits32);
    let built = VIEWS_BUILT.with(std::cell::Cell::get) - before;
    assert_eq!(contexts.len(), 5, "every listed thread is answered");
    assert_eq!(built, 1, "one view for five threads");
}

/// S8 (b): `thread_roots` asks the cancel probe while it walks the threads,
/// once every 64: a probe that answers `true` stops a dump of 64 threads
/// there, before the census goes on.
#[test]
fn the_thread_walk_asks_the_cancel_probe() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let (mut spec, base) = standard();
    for id in 8..(8 + 63) {
        spec.threads.push(thread64(id, TEB, base + 0x1000));
    }
    let file = DumpFile::write("thread-stride", &spec);
    let loader = file.load();
    let asked = std::sync::Arc::new(AtomicUsize::new(0));
    let seen = asked.clone();
    let probe: crate::cancel::CancelProbe = std::sync::Arc::new(move || {
        seen.fetch_add(1, Ordering::Relaxed);
        true
    });
    let checkpoint = crate::cancel::Checkpoint::new(Some(&probe));
    let widths: std::collections::BTreeSet<u8> = [8].into_iter().collect();
    let mut refusals = Vec::new();
    let walked = super::super::dump::thread_roots(&loader, &widths, &mut refusals, &checkpoint);
    assert!(
        walked.is_err(),
        "the 64th thread asks, and the answer is cancel"
    );
    assert_eq!(asked.load(Ordering::Relaxed), 1);
}

/// A listed image whose last section is followed by reserved space inside its
/// `SizeOfImage` — the shape of the 32-bit `kernel32.dll` in every x86 witness
/// dump — has its extent proven by its allocation, reserved rows included, and
/// the module set says no `PE0227` for it.
#[test]
fn an_image_whose_tail_is_reserved_has_its_extent_proven() {
    const MEM_IMAGE: u32 = 0x100_0000;
    let (mut spec, base) = standard();
    let size = u64::from(spec.modules[0].2);
    assert!(size > 0x1000, "the fixture image has a tail to reserve");
    let tail = size - 0x1000;
    spec.info = Some(vec![
        (base, base, tail, MEM_COMMIT),
        (base + tail, base, 0x1000, MEM_RESERVE),
    ]);
    spec.kinds.insert(base, MEM_IMAGE);
    spec.kinds.insert(base + tail, MEM_IMAGE);
    let file = DumpFile::write("reserved-tail", &spec);
    let set = file.load().module_set().expect("the module set answers");
    let member = set
        .modules
        .iter()
        .find(|module| module.base == base)
        .expect("the listed image is a member");
    assert_eq!(member.extent.allocation, Some(size), "{:?}", member.extent);
    assert!(member.extent.is_proven(), "{:?}", member.extent);
    let named: Vec<_> = set
        .diagnostics
        .by_code(crate::diagnostics::MODULE_SET_EXTENT_NOT_PROVEN)
        .iter()
        .map(ToString::to_string)
        .collect();
    assert!(named.is_empty(), "{named:?}");
}

/// **A fixture dump whose write fails leaves no file behind** (task
/// FLAKE-ROOT). `D:\w8t` held `rdex-census-dump-info-max-*.dmp` files of
/// 0 bytes from 2026-10-10 17:56: `std::fs::write` had created the file,
/// the write failed (the drive was full), and the panic came before the
/// `DumpFile` guard existed, so nothing removed it. Here the writer creates
/// the file and then fails.
#[test]
fn a_fixture_dump_whose_write_fails_leaves_no_file_behind() {
    let mut written = None;
    let outcome = DumpFile::write_with("write-fails", b"MDMP", |path, _| {
        std::fs::write(path, b"")?;
        written = Some(path.to_path_buf());
        Err(std::io::Error::other("the drive is full"))
    });
    assert!(outcome.is_err(), "the failed write is an error");
    let path = written.expect("the writer ran");
    assert!(
        !path.exists(),
        "{} was left behind by a write that failed",
        path.display()
    );
}

/// **The fixture dump of a killed run is removed by a later one** (task
/// FLAKE-ROOT): no `Drop` runs in a process that is killed, and four
/// complete fixture dumps of 2026-10-10 were still in `D:\w8t` on 10-14.
/// An hour-old file of the prefix goes; a fresh one (another run's, in use)
/// and a file of another name stay.
#[test]
fn the_fixture_dump_of_a_killed_run_is_removed_by_a_later_one() {
    let dir = std::env::temp_dir().join(format!("rdex-census-sweep-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("scratch dir");
    let file = |name: &str, age: std::time::Duration| {
        let path = dir.join(name);
        let f = std::fs::File::create(&path).expect("a scratch file");
        f.set_modified(std::time::SystemTime::now() - age)
            .expect("set its mtime");
        path
    };
    let killed = file(
        &format!("{FIXTURE_PREFIX}info-max-1-2.dmp"),
        std::time::Duration::from_secs(2 * 3600),
    );
    let fresh = file(
        &format!("{FIXTURE_PREFIX}info-max-3-4.dmp"),
        std::time::Duration::from_secs(60),
    );
    let other = file("someone-else.dmp", std::time::Duration::from_secs(2 * 3600));
    sweep_stale_fixture_dumps_in(&dir);
    let left = (killed.exists(), fresh.exists(), other.exists());
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(
        left,
        (false, true, true),
        "(killed, fresh, other) still there"
    );
}
