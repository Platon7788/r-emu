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
//! - `page\t<page>\t<captured bytes>\t<zero 0|1>\t<fnv-1a 64>`: every 4 KiB
//!   page any range touches, its captured part only;
//! - `module\t<base>\t<size>\t<timestamp>\t<checksum>\t<debug id|->\t<debug file|->\t<file name>`;
//! - `thread\t<id>`;
//! - `heap\t<32|64>\t<base>\t<kind>\t<front end>\t<discovery>`;
//! - `segment\t<32|64>\t<heap>\t<base>\t<first block>\t<end>`: `[base, first
//!   block)` is the segment's own header, which rdex reports as a gap and
//!   cdb lists as a busy block;
//! - `block\t<32|64>\t<heap>\t<address>\t<user|->\t<user size|->\t<block size>\t<state>\t<origin>`;
//! - `refusal\t<32|64>\t<heap|->\t<code>`;
//! - `word\t<address>\t<value|absent>`: the pointer-sized word at each
//!   address of `--probe` (the object census's inputs, task K2's later);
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
    for r in &regions {
        let bytes = r.bytes();
        let mut at = r.start();
        while at < r.end() {
            let page = at & !(PAGE - 1);
            let stop = (page + PAGE).min(r.end());
            let lo = (at - r.start()) as usize;
            let hi = (stop - r.start()) as usize;
            let chunk = &bytes[lo..hi];
            let zero = chunk.iter().all(|&b| b == 0);
            let _ = writeln!(
                t,
                "page\t{page:x}\t{:x}\t{}\t{:016x}",
                chunk.len(),
                u8::from(zero),
                fnv(chunk)
            );
            at = stop;
        }
    }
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
    let _ = writeln!(t, "end\t{blocks:x}");
    Ok(t)
}
