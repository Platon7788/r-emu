//! The three secondary targets' oracles (task FUZZ, "if time allows"):
//! `pe_relocations`, `minidump_streams` and `demangle`. Each is a no-panic,
//! bounded-memory and bounded-work oracle; none has a host reference in the
//! loop (the loader, the dump writer and `UnDecorateSymbolName` are held to
//! these readers by their own host oracles on real inputs).

use rdex::pe_relocations::{
    RelocationSource, apply_relocations_recording, relocation_blocks_of_typed,
};

use super::alloc::{Usage, measure};

/// A relocation source over the fuzzer's bytes: the image is the input, and
/// its first eight bytes name the directory `(rva, size)` inside it.
struct Bytes<'a> {
    image: &'a [u8],
    directory: (u32, u32),
}

impl RelocationSource for Bytes<'_> {
    fn image_bytes(&self) -> &[u8] {
        self.image
    }
    fn relocation_directory(&self) -> Option<(u32, u32)> {
        Some(self.directory)
    }
}

fn u32_at(bytes: &[u8], at: usize) -> u32 {
    bytes
        .get(at..at + 4)
        .map_or(0, |b| u32::from_le_bytes(b.try_into().expect("four bytes")))
}

/// `pe_relocations`: the walk over the input, then the blocks applied to a
/// copy of it with a delta the input chooses.
///
/// * The directory is the input's first two words taken modulo its length,
///   so most inputs name a directory inside the image.
/// * Memory: a block is at least its 8-byte header and holds a 32-byte
///   struct and a `Vec` of 4 bytes per 2-byte entry; with growth slack, 32
///   bytes per input byte and 64 KiB.
/// * Work: every block is walked once and every entry applied once; 64
///   bytes allocated per input byte and 256 KiB.
/// * A recorded site's bytes (`rva..rva + width`; an `ABSOLUTE` entry has
///   width 0 and is never written) lie inside the image, every byte the
///   apply changed lies in a recorded site, and a block's entries are
///   `(SizeOfBlock - 8) / 2`.
pub fn relocations(input: &[u8]) -> Result<Usage, String> {
    super::alloc::assert_installed("pe_relocations");
    let len = input.len().max(1) as u32;
    let directory = (u32_at(input, 0) % len, u32_at(input, 4) % len);
    let delta = u64::from(u32_at(input, 8)) << (u32_at(input, 12) % 33);
    let source = Bytes {
        image: input,
        directory,
    };
    let ((result, usage), cpu) = super::work::timed(|| {
        measure(|| {
            let walked = relocation_blocks_of_typed(&source);
            let blocks = match &walked {
                Ok((blocks, _)) => blocks.clone(),
                Err(error) => error.blocks.clone(),
            };
            let mut image = input.to_vec();
            let applied = apply_relocations_recording(&mut image, &blocks, delta, true);
            (walked, blocks, applied, image)
        })
    });
    let (_, blocks, applied, image) = result;
    for block in &blocks {
        let expected = (block.size_of_block.saturating_sub(8) / 2) as usize;
        if block.entries.len() != expected {
            return Err(format!(
                "a block of SizeOfBlock {:#x} holds {} entries, not {expected}",
                block.size_of_block,
                block.entries.len()
            ));
        }
    }
    // A site's bytes are `rva..rva + width`; an `ABSOLUTE` entry is a site
    // of width 0, recorded and never written, so its RVA may be anywhere.
    let mut written = vec![false; input.len()];
    if let Ok((sites, _notes)) = &applied {
        for site in sites {
            let start = site.rva as usize;
            let width = site.kind.width();
            if width == 0 {
                continue;
            }
            let end = start + width;
            if end > input.len() {
                return Err(format!(
                    "a {:?} site was written at RVA {:#x}, past the {}-byte image",
                    site.kind,
                    site.rva,
                    input.len()
                ));
            }
            written[start..end].fill(true);
        }
    }
    // Every byte the apply changed lies in a site it recorded. A refusal
    // returns no sites for the blocks it applied before it, so the check is
    // made only when the apply answered.
    if applied.is_ok()
        && let Some(at) = (0..input.len()).find(|&i| image[i] != input[i] && !written[i])
    {
        return Err(format!(
            "the byte at RVA {at:#x} changed, and no recorded site covers it"
        ));
    }
    let n = input.len();
    if usage.peak > 32 * n + (64 << 10) {
        return Err(format!(
            "a {n}-byte image held {} bytes at its peak",
            usage.peak
        ));
    }
    if usage.total > 64 * n + (256 << 10) {
        return Err(format!("a {n}-byte image allocated {} bytes", usage.total));
    }
    super::work::hold(
        "pe_relocations",
        "image bytes",
        cpu,
        n as u64,
        RELOCATIONS_WORK,
    )?;
    Ok(usage)
}

/// `minidump_streams`: the input's first byte picks one of the stream
/// parsers (modulo 7; 6 is the dump heap walk, [`heaps`]), the rest is the
/// stream.
///
/// * Memory and work: a stream parser holds at most what the stream names
///   and the stream bounds it (`could_hold`); 16 bytes per stream byte and
///   64 KiB at the peak, 64 bytes and 256 KiB in all.
pub fn streams(input: &[u8]) -> Result<Usage, String> {
    super::alloc::assert_installed("minidump_streams");
    use rdex::minidump_streams::{
        parse_comment_stream_a, parse_comment_stream_w, parse_function_table_stream,
        parse_misc_info, parse_process_vm_counters, parse_system_memory_info,
    };
    let Some((&which, stream)) = input.split_first() else {
        return Ok(Usage::default());
    };
    if which % 7 == 6 {
        return heaps(stream);
    }
    let (((), usage), cpu) = super::work::timed(|| {
        measure(|| match which % 7 {
            0 => drop(parse_function_table_stream(stream)),
            1 => drop(parse_system_memory_info(stream)),
            2 => drop(parse_process_vm_counters(stream)),
            3 => drop(parse_misc_info(stream)),
            4 => drop(parse_comment_stream_a(stream)),
            _ => drop(parse_comment_stream_w(stream)),
        })
    });
    let n = stream.len();
    if usage.peak > 16 * n + (64 << 10) {
        return Err(format!(
            "parser {} held {} bytes at its peak over a {n}-byte stream",
            which % 6,
            usage.peak
        ));
    }
    if usage.total > 64 * n + (256 << 10) {
        return Err(format!(
            "parser {} allocated {} bytes over a {n}-byte stream",
            which % 6,
            usage.total
        ));
    }
    super::work::hold(
        "minidump_streams",
        "stream bytes",
        cpu,
        n as u64,
        STREAMS_WORK,
    )?;
    Ok(usage)
}

/// Where the heap branch maps its region: below 4 GiB, so both worlds can
/// live in it.
pub const HEAP_REGION_BASE: u64 = 0x1000_0000;

/// The `ntdll` version the heap branch gives its module: this host's, so the
/// walk's layout tables are accepted and every structure is read.
pub const HEAP_NTDLL_VERSION: [u16; 4] = [10, 0, 26100, 7920];

/// The heap branch's walk of `input` (the stream after the selector) and
/// the region's end.
fn walk_heap_input(input: &[u8]) -> (rdex::dump_heap::DumpHeaps, u64) {
    let offset = |at: usize| {
        input
            .get(at..at + 2)
            .map_or(0, |b| u64::from(u16::from_le_bytes([b[0], b[1]])))
    };
    let (teb, ntdll) = (HEAP_REGION_BASE + offset(0), HEAP_REGION_BASE + offset(2));
    let stream = input.get(4..).unwrap_or_default();
    // Synthetic fixture metadata: the prefix identifies which explicitly
    // measured original-width identity this fuzz world supplies.
    let x86 =
        stream.get(offset(2) as usize + 0x84..offset(2) as usize + 0x86) == Some(&[0x4c, 0x01][..]);
    let (timestamp, image_size) = if x86 {
        (0x0197_3ebf, 0x1bf000)
    } else {
        (0x5ffc_11eb, 0x267000)
    };
    let modules = vec![(
        "C:\\Windows\\System32\\ntdll.dll".to_string(),
        ntdll,
        image_size,
    )];
    let walked = rdex::dump_heap::walk_regions(
        &[(HEAP_REGION_BASE, stream)],
        Some(teb),
        &modules,
        HEAP_NTDLL_VERSION,
        timestamp,
    );
    (walked, HEAP_REGION_BASE + stream.len() as u64)
}

/// The CPU of the heap branch's walk of `input` and the bytes it counts
/// (for the off-line measure of [`HEAP_WORK`]).
pub fn heap_cpu(input: &[u8]) -> (u64, std::time::Duration) {
    let (_, cpu) = super::work::timed(|| measure(|| walk_heap_input(input)));
    (input.len().saturating_sub(4) as u64, cpu)
}

/// `minidump_streams`, selector 6 (task K1): the dump heap walker over one
/// captured region at [`HEAP_REGION_BASE`]. The stream is two `u16`s, the
/// TEB's and `ntdll.dll`'s offsets in the region, then the region's
/// bytes, so the input can build every structure the walk reads (the
/// seeds do, from `dump_heap`'s synthetic heaps).
///
/// * Every reported block starts inside the region (its header is what
///   proved it; a block's body may run past what is captured), but a
///   virtual or large block, which the heap only names.
/// * No two leaf blocks overlap, across all heaps (the walk claims every
///   range once), and `place_at` answers each leaf's first byte with it.
/// * Every block carries the fields its proof establishes, and only those
///   (`HeapBlock`'s table).
/// * A `NotCaptured` gap is outside the region (the memory list is the
///   truth for what is captured).
/// * Memory: a block is at least 8 input bytes and costs 72 bytes and four
///   index entries; list nodes are at least 8 bytes apart; with growth
///   slack, 64 bytes per input byte and 256 KiB at the peak, 160 and 1 MiB
///   in all.
/// * Work: [`HEAP_WORK`], linear in the region's bytes.
pub fn heaps(input: &[u8]) -> Result<Usage, String> {
    use rdex::dump_heap::{BlockOrigin, BlockProof, BlockState, HeapGapKind, HeapPlace};
    let ((walked_end, usage), cpu) = super::work::timed(|| measure(|| walk_heap_input(input)));
    let (walked, end) = walked_end;
    let mut leaves: Vec<(u64, u64)> = Vec::new();
    for (_, block) in walked.blocks() {
        let named_only = matches!(block.origin, BlockOrigin::VirtualAlloc | BlockOrigin::Large);
        if (block.address < HEAP_REGION_BASE || block.address >= end) && !named_only {
            return Err(format!(
                "a block {:#x}..{:#x} outside the region {HEAP_REGION_BASE:#x}..{end:#x}",
                block.address,
                block.end()
            ));
        }
        let internal = matches!(block.state, BlockState::Internal(_));
        let free = block.state == BlockState::Free;
        let established = match block.proof {
            BlockProof::HeaderChecksum | BlockProof::LfhBitmap => !internal,
            BlockProof::VirtualAllocList | BlockProof::LargeAllocTree => {
                block.state == BlockState::Busy
            }
            BlockProof::VsChunkHeader | BlockProof::SegmentLfhBitmap => !internal && !free,
            BlockProof::PageRangeDescriptor => !internal,
            _ => return Err(format!("a proof the oracle does not know: {block:?}")),
        };
        let has = (block.user_address.is_some(), block.user_size.is_some());
        if has != (established, established) {
            return Err(format!(
                "a block whose fields are not what its proof establishes: {block:?}"
            ));
        }
        if !block.is_container() {
            leaves.push((block.address, block.end()));
            match walked.place_at(block.address) {
                HeapPlace::Block(_, found) if found == block => {}
                other => {
                    return Err(format!(
                        "place_at({:#x}) answers {other:?}, not its block",
                        block.address
                    ));
                }
            }
        }
    }
    leaves.sort_unstable();
    for pair in leaves.windows(2) {
        if pair[1].0 < pair[0].1 {
            return Err(format!(
                "two leaf blocks overlap: {:#x}..{:#x} and {:#x}..{:#x}",
                pair[0].0, pair[0].1, pair[1].0, pair[1].1
            ));
        }
    }
    for heap in &walked.heaps {
        for gap in &heap.gaps {
            if gap.kind == HeapGapKind::NotCaptured && gap.start < end && gap.end > HEAP_REGION_BASE
            {
                return Err(format!(
                    "a NotCaptured gap {:#x}..{:#x} over the captured region",
                    gap.start, gap.end
                ));
            }
        }
    }
    let n = input.len().saturating_sub(4);
    if usage.peak > 64 * n + (256 << 10) {
        return Err(format!(
            "the heap walk held {} bytes at its peak over a {n}-byte region",
            usage.peak
        ));
    }
    if usage.total > 160 * n + (1 << 20) {
        return Err(format!(
            "the heap walk allocated {} bytes over a {n}-byte region",
            usage.total
        ));
    }
    super::work::hold(
        "minidump_streams",
        "heap region bytes",
        cpu,
        n as u64,
        HEAP_WORK,
    )?;
    // Task K2: the same region, scanned for the vftable heads the bytes
    // themselves name. Linear in the region, on top of the walk.
    let (((), census_usage), census_cpu) =
        super::work::timed(|| measure(|| census_region(input, &walked)));
    if census_usage.peak > 32 * n + (64 << 10) {
        return Err(format!(
            "the object census held {} bytes at its peak over a {n}-byte region",
            census_usage.peak
        ));
    }
    if census_usage.total > 64 * n + (256 << 10) {
        return Err(format!(
            "the object census allocated {} bytes over a {n}-byte region",
            census_usage.total
        ));
    }
    super::work::hold(
        "minidump_streams",
        "object census bytes",
        census_cpu,
        n as u64,
        OBJECTS_WORK,
    )?;
    Ok(usage)
}

/// Where the synthetic executable section the census analyses is mapped: far
/// enough above the region that no word of the region can name it by
/// accident, so every return address the census decides on is one this oracle
/// put there on purpose.
const CODE_BASE: u64 = HEAP_REGION_BASE + 0x1000_0000;

/// Heads named by pointer-sized words of the region that point back into it,
/// then the census — **and its code analysis**: the input is also a section of
/// code, with stores of those heads at offsets the input names, functions
/// around them, a destructor among them, and a thread parked at a return
/// address inside one, holding a pointer to a candidate.
///
/// Before task K2 stage GREEN part 2 this built a `Prepared` with no spans,
/// no stores and no functions, so the flow (`prepare::flow_from`) and the data
/// flow (`objects::dataflow`) were never fuzzed: the census had nothing to
/// analyse and every lifecycle was `None`.
///
/// **What this does not reach** (task K2 fix round G3, M7 — this comment said
/// the destructor walk was fuzzed, and it is not): the `Prepared` is built
/// here, so `objects::prepare`'s own passes — the section reader, the store
/// scan, the deleting-destructor test over every vftable slot and the
/// destructor walk — never see hostile input from this oracle; a deleting
/// destructor's data flow is reached only as any function's is, through the
/// census's frames. Reaching them needs a `TypeInfo`, which only RTTI recovery
/// from a mapped image builds.
///
/// At most four heads, eight stores, four functions and sixteen stack words,
/// so the work added is a constant number of passes over the code half of the
/// input and the whole thing stays linear in the region.
fn census_region(input: &[u8], heaps: &rdex::dump_heap::DumpHeaps) {
    use rdex::objects::{
        CensusInput, FunctionSpan, ImageSpan, Prepared, ThreadRoots, VftableHead, VptrStore, census,
    };
    use remu64::memory::MemoryTrait as _;
    let stream = input.get(4..).unwrap_or_default();
    let end = HEAP_REGION_BASE + stream.len() as u64;
    let mut heads = Vec::new();
    let mut at = 0;
    while at + 8 <= stream.len() && heads.len() < 4 {
        let word = u64::from_le_bytes(stream[at..at + 8].try_into().unwrap_or([0; 8]));
        if word >= HEAP_REGION_BASE && word < end && word % 8 == 0 {
            heads.push(VftableHead::primary(word, 8));
        }
        at += 8;
    }
    // The second half of the input is code, mapped at `CODE_BASE`: the census
    // decodes it looking for the call before a return address, follows its
    // flow and reads what it stores through its incoming `this`.
    let split = stream.len() / 2;
    let code_bytes = &stream[split.min(stream.len())..];
    let mut code = remu64::memory::OwnedMemory::<4096>::new();
    let mut spans = Vec::new();
    let mut functions = Vec::new();
    let mut stores = Vec::new();
    let mut destructors = Vec::new();
    let mut destructor_classes = std::collections::BTreeMap::new();
    let mut chain_heads = std::collections::BTreeMap::new();
    let mut stack = Vec::new();
    let code_end = CODE_BASE + code_bytes.len() as u64;
    if !code_bytes.is_empty()
        && code
            .map(
                CODE_BASE,
                (code_bytes.len().div_ceil(0x1000)) * 0x1000,
                remu64::memory::Permission::ALL,
            )
            .is_ok()
        && code.write(CODE_BASE, code_bytes).is_ok()
    {
        spans.push(ImageSpan::new(CODE_BASE, code_end, true, false));
        let len = code_bytes.len() as u64;
        // Offsets the input names, so the fuzzer moves the stores, the
        // functions and the parked frame around the code it also chose.
        let offset = |k: usize| -> u64 {
            let b = code_bytes.get(k % code_bytes.len()).copied().unwrap_or(0);
            u64::from(b) * len / 256
        };
        for (i, head) in heads.iter().enumerate() {
            for k in 0..2 {
                let at = CODE_BASE + offset(i * 2 + k);
                stores.push(VptrStore::new(at, head.head));
            }
            chain_heads.insert(head.class_key, vec![head.head]);
        }
        for i in 0..4usize {
            let start = CODE_BASE + offset(8 + i);
            functions.push(FunctionSpan::new(start, Some(code_end)));
            if i == 0 {
                destructors.push(start);
                destructor_classes
                    .insert(start, heads.iter().map(|h| h.class_key).collect::<Vec<_>>());
            }
        }
        // A thread parked at a return address inside the code, holding a
        // pointer to each candidate: the frames are decided and the data flow
        // of the deciding function is read.
        for f in &functions {
            stack.push(f.start + 8);
        }
        for h in &heads {
            stack.push(h.head);
        }
    }
    stores.sort_by_key(|s| (s.at, s.head));
    stores.dedup_by_key(|s| (s.at, s.head));
    functions.sort_by_key(|f| f.start);
    functions.dedup_by_key(|f| f.start);
    destructors.sort_unstable();
    destructors.dedup();
    let deleting = destructors.clone();
    // `Prepared` is `#[non_exhaustive]`, so its fields are set rather than
    // written as a literal.
    let mut prepared = Prepared::from_heads(heads);
    prepared.stores = stores;
    prepared.spans = spans;
    prepared.functions = functions;
    prepared.destructors = destructors;
    // Every class covered by a destructor walk, so the frames decide (a
    // class no walk covers is unknown, task K2 fix round G3, C3).
    let mut seeded: Vec<u64> = destructor_classes.values().flatten().copied().collect();
    seeded.sort_unstable();
    seeded.dedup();
    prepared.destructor_classes = destructor_classes;
    prepared.chain_heads = chain_heads;
    prepared.deleting = deleting;
    prepared.seeded_classes = seeded;
    // The region is also one thread's stack, its pointer named by the first
    // byte, so the stack paths read hostile words too; a second thread's
    // stack is the synthetic one above, which names the code.
    let sp = HEAP_REGION_BASE + u64::from(input.first().copied().unwrap_or(0)) * 8;
    let stack_bytes: Vec<u8> = stack.iter().flat_map(|w| w.to_le_bytes()).collect();
    const STACK_BASE: u64 = CODE_BASE + 0x1000_0000;
    let stack_end = STACK_BASE + stack_bytes.len() as u64;
    let mut regions: Vec<(u64, &[u8])> = vec![(HEAP_REGION_BASE, stream)];
    let mut threads =
        vec![ThreadRoots::new(1, 8, (HEAP_REGION_BASE, end)).with_context(sp, vec![sp, end])];
    if !stack_bytes.is_empty() {
        regions.push((STACK_BASE, stack_bytes.as_slice()));
        threads.push(
            ThreadRoots::new(2, 8, (STACK_BASE, stack_end))
                .with_context(STACK_BASE, vec![CODE_BASE]),
        );
    }
    let _ = census(&CensusInput::new(
        &regions, heaps, &prepared, &threads, &code,
    ));
}

/// `demangle`: the input as a name (lossily UTF-8), through `demangle::any`,
/// and an MSVC name also through `demangle::msvc_structured` (task
/// DEMANGLE-SIG), in the same measurement.
///
/// * The structure: the same text and the same refusal as `any`'s, never
///   a `TextMismatch`, at most one node per byte of its text, and the
///   memory and CPU below are for both calls together.
/// * The demanglers run on their own thread with their own stack
///   (`DEMANGLER_STACK_SIZE`), refuse a name past `MAX_MANGLED_LENGTH`
///   (`MAX_MSVC_MANGLED_LENGTH` for MSVC) and cut the output at
///   `MAX_DEMANGLED_LEN`; the thread's stack is not heap.
/// * No panic: `demangle/mod.rs` catches a demangler's panic on its own
///   thread and answers it as a `Rejected` whose reason begins `the
///   demangler panicked`. The fuzz target's panic hook sees the panic
///   before it is caught; the replay test, which has no such hook, sees
///   only that answer, so the answer is a finding here too. A panic in a
///   demangler is a debug build's arithmetic overflow or an index out of
///   bounds, which a release build answers differently or not at all.
/// * Memory: the name, the output at its cap and the demangler's own
///   nodes — 256 bytes per input byte and 1 MiB at the peak. In all, 1 KiB
///   per step of the Itanium parse budget (`STEPS_PER_BYTE` 64 per byte
///   plus `STEPS_BASE` 4,096, `vendor/cpp_demangle`): a backtracking parse
///   allocates on its discarded attempts, and the budget, not the name,
///   bounds how many there are (fix round 1: 250 bytes per step at most,
///   measured on the `demangle` target's findings of a 216-byte name that
///   allocated 4.4 MB and held 323 KB). A parser that backtracked without
///   bound fails it.
pub fn demangle(input: &[u8]) -> Result<Usage, String> {
    use rdex::demangle::msvc_signature::StructureRefusal;
    super::alloc::assert_installed("demangle");
    let name = String::from_utf8_lossy(input);
    // Task DEMANGLE-SIG: an MSVC name is also built into its structure
    // (`msvc_structured`), inside the same measurement, so the structure is
    // held to the same memory and CPU bounds as the text.
    let msvc = name.starts_with('?') || name.starts_with(".?A");
    let (((answer, structured), usage), cpu) = super::work::timed_process(|| {
        measure(|| {
            let answer = rdex::demangle::any(&name);
            let structured = msvc.then(|| rdex::demangle::msvc_structured(&name));
            // Fix round 1 (I1): the canonical key is built in the same
            // measurement, so its bytes are held to the same bounds.
            if let Some(Ok(Ok(rdex::demangle::msvc_signature::MsvcSymbol::Function(f)))) =
                structured
                    .as_ref()
                    .map(|s| s.as_ref().map(|s| &s.structure))
            {
                std::hint::black_box(f.key_bytes());
            }
            (answer, structured)
        })
    });
    for refusal in [
        answer.as_ref().err(),
        structured.as_ref().and_then(|s| s.as_ref().err()),
    ]
    .into_iter()
    .flatten()
    {
        if let rdex::demangle::DemangleError::Rejected { flavor, reason, .. } = refusal
            && reason.starts_with("the demangler panicked")
        {
            return Err(format!(
                "the {flavor} demangler's answer is a caught panic: {reason}"
            ));
        }
    }
    if let Some(structured) = &structured {
        // The structure's text is `any`'s, its refusal is `any`'s, and a
        // structure that does not render to its text is a finding.
        match (&answer, structured) {
            (Ok(text), Ok(s)) if text.name == s.name => {}
            (Err(a), Err(b)) if a == b => {}
            (a, b) => return Err(format!("`any` answered {a:?}, `msvc_structured` {b:?}")),
        }
        if let Ok(s) = structured {
            match &s.structure {
                Err(StructureRefusal::TextMismatch { rendered }) => {
                    return Err(format!(
                        "the structure renders to `{rendered}`, not to `{}`",
                        s.name
                    ));
                }
                Ok(symbol) if symbol.node_count() > s.name.len() => {
                    return Err(format!(
                        "a structure of {} nodes for a text of {} bytes",
                        symbol.node_count(),
                        s.name.len()
                    ));
                }
                _ => {}
            }
        }
    }
    let n = input.len();
    if usage.peak > 256 * n + (1 << 20) {
        return Err(format!(
            "a {n}-byte name held {} bytes at its peak",
            usage.peak
        ));
    }
    if usage.total > 1024 * (64 * n + 4096) + (4 << 20) {
        return Err(format!(
            "a {n}-byte name allocated {} bytes in {} allocations",
            usage.total, usage.calls
        ));
    }
    super::work::hold("demangle", "name bytes", cpu, n as u64, DEMANGLE_WORK)?;
    Ok(usage)
}

/// The CPU each secondary oracle allows per input byte and per input:
/// measured in the replay's debug build over the committed inputs and up
/// to 600 corpus inputs each (task FUZZ fix round 1), each about ten times
/// the most measured per byte and the most any small input took:
///
/// * `pe_relocations`: 1.2 us per byte, 97 us;
/// * `minidump_streams`: 183 ns per byte, 22 us;
/// * `demangle`: its process CPU (the demangler runs on a helper thread),
///   14 ms for a 207-byte name — 66 us per byte, the step and visit
///   budgets' own linear cost — and the base covers the helper's wake-up.
pub const RELOCATIONS_WORK: super::work::Linear = super::work::Linear {
    per_unit: std::time::Duration::from_micros(12),
    base: std::time::Duration::from_millis(1),
};
pub const STREAMS_WORK: super::work::Linear = super::work::Linear {
    per_unit: std::time::Duration::from_micros(2),
    base: std::time::Duration::from_millis(1),
};
/// The heap branch of `minidump_streams` (task K1): measured as the others
/// were (K1 fix round 1, `measure_the_heap_work` in `fuzz_regressions.rs`):
/// the replay's debug build over the 3 committed heap inputs and the 480
/// heap inputs of the 617-input corpus of K1's 900-second run, 2026-10-02:
/// at most 5 ns per region byte (inputs of 4 KiB or more) and 15.6 us for
/// any smaller input, the least of three runs. The per-byte bound is about
/// ten times that; the base is the other secondary targets' 1 ms, not ten
/// times the 15.6 us: a 200 us base was exceeded by six inputs of 143 to 724
/// bytes in a 660-second run with four workers, each a timing outlier (all
/// six pass the debug replay, and the first ran 20,000 times in the fuzz
/// build alone without failing).
pub const HEAP_WORK: super::work::Linear = super::work::Linear {
    per_unit: std::time::Duration::from_nanos(50),
    base: std::time::Duration::from_millis(1),
};
/// The object-census branch of the heap selector (task K2): one linear scan
/// of the same region, then the drafts, the container ownership and the
/// stack read over it.
///
/// **Measured** (2026-10-05, task K2 stage GREEN, debug replay): the three
/// heap inputs of 37.5 KiB cost 77 to 86 ns per region byte, the least of
/// five runs each. The census reads the region as words of both widths,
/// makes a draft per candidate, decides each busy block's owner and reads
/// the region again as a thread's stack, so it costs more per byte than the
/// heap walk whose 50 ns this bound was borrowed from until this
/// measurement — and that borrowed bound sat within 5% of what the census
/// already cost, which is why it broke on a change that added 10%. On a
/// host also running other cargo jobs the same inputs read up to 233 ns per
/// byte, noise and cache contention included.
///
/// **Re-measured** (2026-10-05, task K2 stage GREEN part 2, the same debug
/// replay) once [`census_region`] gained the code-analysis path — a synthetic
/// executable section, stores, functions, a destructor and a thread parked at
/// a return address, so the flow, the data flow and the destructor walk run:
/// **96 to 171 ns per region byte** over fifteen runs (three inputs, five runs
/// each, on a host also running the rest of the suite), the least per input 96
/// to 97 ns. So the code analysis added about a fifth to the least figure, and
/// the 500 ns bound still sits about five times above it and three times above
/// the worst seen here. Allocation is well inside the two bounds above this
/// call: peak 385 to 390 KiB against 1.27 MiB, total 502 to 509 KiB against
/// 2.67 MiB.
///
/// The bound is 500 ns per byte: twice the worst a loaded host showed, so
/// host noise does not fail it, and about five times the measured cost (six
/// before the re-measurement above), so a regression of that size does. The
/// allocation bounds above this call are the tight ones.
pub const OBJECTS_WORK: super::work::Linear = super::work::Linear {
    per_unit: std::time::Duration::from_nanos(500),
    base: std::time::Duration::from_millis(1),
};
pub const DEMANGLE_WORK: super::work::Linear = super::work::Linear {
    per_unit: std::time::Duration::from_micros(700),
    base: std::time::Duration::from_millis(150),
};
