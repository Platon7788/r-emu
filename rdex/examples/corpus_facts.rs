//! `cargo run -p rdex --release --example corpus_facts -- <dump.dmp> --out <facts.tsv>
//!     [--probe <addresses.txt> --word-bytes <4|8>]`
//!
//! Task DUMP-CORPUS: everything `cargo xtask corpus-check` compares, read
//! out of one dump by rdex into a TSV, so that the comparators live in
//! `xtask` (std-only, unit-tested with injected differences) and only the
//! reading needs rdex. One line per fact, numbers in lowercase hex:
//!
//! - `facts\t1\t<sha256>\t<file size>\t<view>`: the schema, the dump's
//!   identity, and which loader read it (`native`, or `native-of-wow64`
//!   when `MinidumpLoader::load` refused the 64-bit view of a WOW64
//!   process and `load_native_view_of_wow64` read it);
//! - `stream\t<type>\t<size>`: every directory entry;
//! - `range\t<start>\t<end>`: every captured range;
//! - `page\t<page>\t<captured bytes>\t<zero 0|1>\t<fnv-1a 64>`: one line
//!   per 4 KiB page any range touches, its captured part only, merged
//!   across ranges so the line does not depend on how the writer split
//!   them (a whole page hashes as its bytes, a partial one as its runs with
//!   their offsets);
//! - `overlap\t<ranges dropped>\t<bytes captured twice>`: ranges the memory
//!   view left out because they began inside one already kept, and bytes
//!   two kept ranges both carry (read once);
//! - `module\t<base>\t<size>\t<timestamp>\t<checksum>\t<debug id|->\t<debug file|->\t<file name>`;
//! - `thread\t<id>`;
//! - `stack\t<thread>\t<start>\t<end>\t<words read>` and
//!   `sword\t<address>\t<32-bit word>`: each thread's stack as the thread
//!   list records it, and those of its words the dump holds (at most
//!   65 536 per thread);
//! - `heap\t<32|64>\t<base>\t<kind>\t<front end>\t<discovery>`;
//! - `segment\t<32|64>\t<heap>\t<base>\t<first block>\t<end>`: `[base, first
//!   block)` is the segment's own header, which rdex reports as a gap and
//!   cdb lists as a busy block;
//! - `block\t<32|64>\t<heap>\t<address>\t<user|->\t<user size|->\t<block size>\t<state>\t<origin>`;
//! - `refusal\t<32|64>\t<heap|->\t<code>`;
//! - `word\t<address>\t<value|absent>`: the pointer-sized word at each
//!   address of `--probe`;
//! - `census\t<ok|refused>\t<candidates>\t<unverified>`, then `cobject` and
//!   `vword`: task K2, rdex's object census;
//! - `end\t<blocks>`: written last, so a cut file is told from a short one.
//!
//! The file is the comparators' input, not a report: it holds addresses
//! and hashes of page contents and stays under the corpus directory, out of
//! the repository.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::io::Write as _;

use minidump::Module as _;
use rdex::MinidumpLoader;
use rdex::dump_heap::{BlockOrigin, BlockState, HeapWalkOptions, HeapWidth, walk_dump_heaps};
use sha2::{Digest, Sha256};

const PAGE: u64 = 0x1000;
/// The most addresses a probe file may name.
const MAX_PROBES: usize = 100_000;
/// The most 32-bit words read from one thread's stack (256 KiB).
const MAX_STACK_WORDS: usize = 65_536;

fn usage() -> ! {
    eprintln!(
        "usage: corpus_facts <dump.dmp> --out <facts.tsv> [--probe <addresses.txt> --word-bytes <4|8>]"
    );
    std::process::exit(2)
}

fn fnv(bytes: &[u8]) -> u64 {
    let mut h = 0xcbf2_9ce4_8422_2325u64;
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}

fn width(w: HeapWidth) -> &'static str {
    match w {
        HeapWidth::Bits32 => "32",
        _ => "64",
    }
}

fn state(s: BlockState) -> String {
    match s {
        BlockState::Busy => "busy".into(),
        BlockState::Free => "free".into(),
        BlockState::Internal(kind) => format!("internal:{kind:?}"),
        other => format!("{other:?}"),
    }
}

fn origin(o: BlockOrigin) -> &'static str {
    match o {
        BlockOrigin::Backend { .. } => "backend",
        BlockOrigin::Lfh { .. } => "lfh",
        BlockOrigin::VirtualAlloc => "virtual",
        BlockOrigin::Vs { .. } => "vs",
        BlockOrigin::PageRange { .. } => "pagerange",
        BlockOrigin::Large => "large",
        _ => "other",
    }
}

fn opt(v: Option<u64>) -> String {
    v.map_or_else(|| "-".to_string(), |v| format!("{v:x}"))
}

/// A field with its tabs and line breaks replaced, so one fact is one line.
fn field(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c == '\t' || c == '\n' || c == '\r' {
                ' '
            } else {
                c
            }
        })
        .collect()
}

fn main() {
    let mut args = std::env::args().skip(1);
    let mut dump = None;
    let mut out = None;
    let mut probe = None;
    let mut word_bytes = 8usize;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--out" => out = args.next(),
            "--probe" => probe = args.next(),
            "--word-bytes" => {
                word_bytes = match args.next().as_deref() {
                    Some("4") => 4,
                    Some("8") => 8,
                    _ => usage(),
                }
            }
            _ if dump.is_none() => dump = Some(arg),
            _ => usage(),
        }
    }
    let (Some(dump), Some(out)) = (dump, out) else {
        usage()
    };
    match facts(&dump, probe.as_deref(), word_bytes) {
        Ok(text) => {
            let mut file = std::fs::File::create(&out).unwrap_or_else(|e| {
                eprintln!("corpus_facts: {out}: {e}");
                std::process::exit(1)
            });
            if let Err(e) = file.write_all(text.as_bytes()) {
                eprintln!("corpus_facts: {out}: {e}");
                std::process::exit(1);
            }
        }
        Err(e) => {
            eprintln!("corpus_facts: {dump}: {e}");
            std::process::exit(1);
        }
    }
}

fn facts(path: &str, probe: Option<&str>, word_bytes: usize) -> Result<String, String> {
    let mut hasher = Sha256::new();
    let mut file = std::fs::File::open(path).map_err(|e| e.to_string())?;
    let mut size = 0u64;
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = std::io::Read::read(&mut file, &mut buf).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        size += n as u64;
    }
    let sha: String = hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let (loader, view) = match MinidumpLoader::load(path) {
        Ok(loader) => (loader, "native"),
        Err(first) => match MinidumpLoader::load_native_view_of_wow64(path) {
            Ok(loader) => (loader, "native-of-wow64"),
            Err(_) => return Err(format!("refused by the loader: {first:#}")),
        },
    };
    let mut t = String::new();
    let _ = writeln!(t, "facts\t1\t{sha}\t{size:x}\t{view}");
    for entry in loader.get_dump().all_streams() {
        let _ = writeln!(
            t,
            "stream\t{:x}\t{:x}",
            entry.stream_type, entry.location.data_size
        );
    }
    // Memory: the ranges, then each page's captured part.
    let regions: Vec<_> = loader.captured_regions().collect();
    for r in &regions {
        let _ = writeln!(t, "range\t{:x}\t{:x}", r.start(), r.end());
    }
    let spans: Vec<(u64, &[u8])> = regions.iter().map(|r| (r.start(), r.bytes())).collect();
    let (pages, overlap_bytes) = page_facts_counting(&spans);
    for p in pages {
        let _ = writeln!(
            t,
            "page\t{:x}\t{:x}\t{}\t{:016x}",
            p.page,
            p.captured,
            u8::from(p.zero),
            p.hash
        );
    }
    // Ranges the memory view left out because they began inside a range
    // already kept, and bytes two kept ranges both carry.
    let dropped = rdex::MinidumpMemory::new(loader.get_dump())
        .overlapping_regions()
        .len();
    let _ = writeln!(t, "overlap\t{dropped:x}\t{overlap_bytes:x}");
    for m in loader.get_modules() {
        let name = m.name.rsplit(['\\', '/']).next().unwrap_or(&m.name);
        let _ = writeln!(
            t,
            "module\t{:x}\t{:x}\t{:x}\t{:x}\t{}\t{}\t{}",
            m.raw.base_of_image,
            m.raw.size_of_image,
            m.raw.time_date_stamp,
            m.raw.checksum,
            m.debug_identifier()
                .map_or_else(|| "-".to_string(), |d| field(&d.to_string())),
            m.debug_file()
                .map_or_else(|| "-".to_string(), |d| field(&d)),
            field(name)
        );
    }
    for tid in loader.thread_ids() {
        let _ = writeln!(t, "thread\t{tid:x}");
    }
    // Each thread's stack as the thread list records it, and its 32-bit
    // words as the dump holds them (wherever in the dump they are: a full
    // dump keeps them in its Memory64 list), at most MAX_STACK_WORDS each.
    let mut stacks = Vec::new();
    let mut sorted: Vec<&rdex::CapturedRegion<'_>> = regions.iter().collect();
    sorted.sort_by_key(|r| r.start());
    let word_at = |address: u64| -> Option<u32> {
        let i = sorted.partition_point(|r| r.start() <= address);
        let b = sorted[i.checked_sub(1)?].bytes_at(address, 4)?;
        Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    };
    if let Ok(list) = loader
        .get_dump()
        .get_stream::<minidump::MinidumpThreadList>()
    {
        for th in &list.threads {
            let start = th.raw.stack.start_of_memory_range;
            let end = start.saturating_add(u64::from(th.raw.stack.memory.data_size));
            let mut words = Vec::new();
            let mut at = start.next_multiple_of(4);
            while at + 4 <= end && words.len() < MAX_STACK_WORDS {
                if let Some(v) = word_at(at) {
                    words.push((at, v));
                }
                at += 4;
            }
            stacks.push((start, end));
            // A sibling stack the thread list does not name: the 32-bit
            // stack of a WOW64 thread, whose list entry is the 64-bit one.
            for range in teb_stacks(&spans, th.raw.teb) {
                let overlaps = stacks.iter().any(|&(lo, hi)| range.0 < hi && lo < range.1);
                if !overlaps {
                    stacks.push(range);
                }
            }
            let _ = writeln!(
                t,
                "stack\t{:x}\t{start:x}\t{end:x}\t{:x}",
                th.raw.thread_id,
                words.len()
            );
            for (a, v) in words {
                let _ = writeln!(t, "sword\t{a:x}\t{v:x}");
            }
        }
    }
    let heaps = walk_dump_heaps(&loader, &HeapWalkOptions::new()).map_err(|e| format!("{e:?}"))?;
    let mut blocks = 0usize;
    for heap in &heaps.heaps {
        let w = width(heap.width);
        let _ = writeln!(
            t,
            "heap\t{w}\t{:x}\t{:?}\t{:?}\t{:?}",
            heap.base, heap.kind, heap.front_end, heap.discovery
        );
        for s in &heap.segments {
            let _ = writeln!(
                t,
                "segment\t{w}\t{:x}\t{:x}\t{:x}\t{:x}",
                heap.base, s.base, s.first_block, s.end
            );
        }
        for b in &heap.blocks {
            blocks += 1;
            let _ = writeln!(
                t,
                "block\t{w}\t{:x}\t{:x}\t{}\t{}\t{:x}\t{}\t{}",
                heap.base,
                b.address,
                opt(b.user_address),
                opt(b.user_size),
                b.block_size,
                state(b.state),
                origin(b.origin)
            );
        }
        for r in &heap.refusals {
            let _ = writeln!(t, "refusal\t{w}\t{:x}\t{}", heap.base, r.code());
        }
    }
    for (w, r) in &heaps.refusals {
        let _ = writeln!(t, "refusal\t{}\t-\t{}", width(*w), r.code());
    }
    if let Some(probe) = probe {
        let text = std::fs::read_to_string(probe).map_err(|e| format!("{probe}: {e}"))?;
        let addresses: BTreeSet<u64> = text
            .lines()
            .filter_map(|l| u64::from_str_radix(l.trim().trim_start_matches("0x"), 16).ok())
            .take(MAX_PROBES)
            .collect();
        let mut sorted: Vec<_> = regions.iter().collect();
        sorted.sort_by_key(|r| r.start());
        for address in addresses {
            // The last region starting at or before the address.
            let i = sorted.partition_point(|r| r.start() <= address);
            let word = i
                .checked_sub(1)
                .and_then(|i| sorted[i].bytes_at(address, word_bytes))
                .map(|b| {
                    let mut v = [0u8; 8];
                    v[..word_bytes].copy_from_slice(b);
                    u64::from_le_bytes(v)
                });
            let _ = writeln!(
                t,
                "word\t{address:x}\t{}",
                word.map_or_else(|| "absent".to_string(), |v| format!("{v:x}"))
            );
        }
    }
    write_census(&mut t, &loader, &spans, &heaps, &stacks);
    let _ = writeln!(t, "end\t{blocks:x}");
    Ok(t)
}

/// `NtTib.StackLimit..StackBase` of a TEB and of its WOW64 sibling, when
/// the self-pointer proves the width. A 64-bit writer's thread list names
/// the 64-bit stack; the 32-bit objects of a WOW64 process live on the other.
fn teb_stacks(regions: &[(u64, &[u8])], teb: u64) -> Vec<(u64, u64)> {
    let mut out = Vec::new();
    for address in [teb, teb.wrapping_add(0x2000), teb.wrapping_sub(0x2000)] {
        // 32-bit: StackBase +4, StackLimit +8, Self +0x18.
        if let Some(range) = tib_stack(regions, address, 4, 4, 8, 0x18) {
            out.push(range);
        }
        // 64-bit: StackBase +8, StackLimit +0x10, Self +0x30.
        if let Some(range) = tib_stack(regions, address, 8, 8, 0x10, 0x30) {
            out.push(range);
        }
    }
    out
}

fn tib_stack(
    regions: &[(u64, &[u8])],
    teb: u64,
    width: u8,
    base_off: u64,
    limit_off: u64,
    self_off: u64,
) -> Option<(u64, u64)> {
    let word = |at| -> Option<u64> {
        let i = regions.partition_point(|&(start, _)| start <= at);
        let (start, bytes) = regions.get(i.checked_sub(1)?)?;
        let offset = usize::try_from(at - start).ok()?;
        let n = width as usize;
        let b = bytes.get(offset..offset.checked_add(n)?)?;
        Some(if width == 8 {
            u64::from_le_bytes(b.try_into().ok()?)
        } else {
            u64::from(u32::from_le_bytes(b[..4].try_into().ok()?))
        })
    };
    if word(teb + self_off)? != teb {
        return None;
    }
    let base = word(teb + base_off)?;
    let limit = word(teb + limit_off)?;
    if limit < base && base - limit <= (16 << 20) {
        Some((limit, base))
    } else {
        None
    }
}

fn write_census(
    t: &mut String,
    loader: &rdex::MinidumpLoader<'_>,
    spans: &[(u64, &[u8])],
    heaps: &rdex::dump_heap::DumpHeaps,
    stacks: &[(u64, u64)],
) {
    let memory = rdex::MinidumpMemory::new(loader.get_dump());
    let mut infos = Vec::new();
    for module in loader.get_modules() {
        let base = module.raw.base_of_image;
        let size = u64::from(module.raw.size_of_image);
        if let Ok(info) = rdex::rtti::recover_types_from_memory(&memory, base, None) {
            infos.push((base, size, info));
        }
    }
    let images: Vec<rdex::objects::ImageTypes<'_>> = infos
        .iter()
        .map(|(base, size, types)| rdex::objects::ImageTypes::new(*base, *size, types))
        .collect();
    let prepared = rdex::objects::prepare(&images, spans);
    let census = rdex::objects::census(&rdex::objects::CensusInput::new(
        spans,
        heaps,
        &prepared,
        stacks,
        &[],
    ));
    rdex::objects::write_facts(t, &census);
}

/// One page's captured part.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PageFact {
    page: u64,
    captured: u64,
    zero: bool,
    hash: u64,
}

/// Every page the regions touch, with its captured part.
#[cfg(test)]
fn page_facts(regions: &[(u64, &[u8])]) -> Vec<PageFact> {
    page_facts_counting(regions).0
}

/// [`page_facts`] and the bytes captured more than once.
fn page_facts_counting(regions: &[(u64, &[u8])]) -> (Vec<PageFact>, u64) {
    // Every (page, offset in the page, bytes) piece, in address order.
    let mut pieces: Vec<(u64, usize, &[u8])> = Vec::new();
    for &(start, bytes) in regions {
        let end = start + bytes.len() as u64;
        let mut at = start;
        while at < end {
            let page = at & !(PAGE - 1);
            let stop = (page + PAGE).min(end);
            let chunk = &bytes[(at - start) as usize..(stop - start) as usize];
            pieces.push((page, (at - page) as usize, chunk));
            at = stop;
        }
    }
    pieces.sort_by_key(|&(page, offset, chunk)| (page, offset, std::cmp::Reverse(chunk.len())));
    let mut out = Vec::new();
    let mut overlap = 0u64;
    let mut i = 0;
    while i < pieces.len() {
        let page = pieces[i].0;
        // The page's captured bytes as maximal runs `(offset, bytes)`; a
        // byte a later piece repeats is counted as overlap and read once.
        let mut runs: Vec<(usize, Vec<u8>)> = Vec::new();
        let mut covered = 0usize; // one past the last byte placed
        while i < pieces.len() && pieces[i].0 == page {
            let (_, offset, chunk) = pieces[i];
            let skip = covered.saturating_sub(offset).min(chunk.len());
            overlap += skip as u64;
            let rest = &chunk[skip..];
            if !rest.is_empty() {
                let at = offset + skip;
                match runs.last_mut() {
                    Some((o, b)) if *o + b.len() == at => b.extend_from_slice(rest),
                    _ => runs.push((at, rest.to_vec())),
                }
                covered = at + rest.len();
            }
            i += 1;
        }
        let captured: usize = runs.iter().map(|(_, b)| b.len()).sum();
        let zero = runs.iter().all(|(_, b)| b.iter().all(|&x| x == 0));
        // A whole page hashes as its bytes; a partial one as its runs,
        // each with its offset, so the hash names which bytes it saw.
        let hash = if runs.len() == 1 && captured == PAGE as usize {
            fnv(&runs[0].1)
        } else {
            let mut h = Vec::with_capacity(captured + 4 * runs.len());
            for (o, b) in &runs {
                h.extend_from_slice(&(*o as u32).to_le_bytes());
                h.extend_from_slice(b);
            }
            fnv(&h)
        };
        out.push(PageFact {
            page,
            captured: captured as u64,
            zero,
            hash,
        });
    }
    (out, overlap)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A writer that splits one captured stretch into two ranges, or lists
    /// its ranges in another order, describes the same pages: one fact per
    /// page, the same hash (DUMP-CORPUS fix round 1).
    #[test]
    fn page_facts_do_not_depend_on_how_a_writer_splits_its_ranges() {
        let bytes: Vec<u8> = (0..3 * PAGE as usize).map(|i| (i % 251) as u8).collect();
        let whole = page_facts(&[(0x10000, &bytes)]);
        assert_eq!(whole.len(), 3);
        for cut in [1usize, 0x800, 0x1000, 0x1801, 0x2fff] {
            let split = page_facts(&[
                (0x10000 + cut as u64, &bytes[cut..]),
                (0x10000, &bytes[..cut]),
            ]);
            assert_eq!(split, whole, "cut at {cut:#x}");
        }
        // A partial page: the same captured bytes, however split.
        let tail = &bytes[..0x900];
        let one = page_facts(&[(0x20100, tail)]);
        let two = page_facts(&[(0x20100, &tail[..0x300]), (0x20400, &tail[0x300..])]);
        assert_eq!(one, two);
        assert_eq!(one[0].captured, 0x900);
    }

    /// Overlapping ranges are counted, and their bytes are not counted twice.
    #[test]
    fn overlapping_ranges_are_counted_and_read_once() {
        let bytes = vec![7u8; PAGE as usize];
        let (pages, overlap) =
            page_facts_counting(&[(0x10000, &bytes), (0x10800, &bytes[..0x400])]);
        assert_eq!(pages.len(), 1);
        assert_eq!(pages[0].captured, PAGE);
        assert_eq!(overlap, 0x400);
    }
}
