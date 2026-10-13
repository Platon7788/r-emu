//! The pointer-table scan's output and decode work on the real images the
//! latency suite uses — task R13's cross-revision evidence, kept runnable.
//!
//! Task R13 (VectRE R13) decodes overlapping `.pdata` entries once (a nested
//! entry as its container, a partial one clipped at the next begin)
//! and tied the scan's decode budget to `SizeOfImage`. Neither
//! may change what an honest image yields. This prints, per image and door,
//! an FNV-1a digest of the tables' whole `Debug` form and one of the
//! diagnostics (the summary's decode clause cut out, since the clause itself
//! is new), the bytes handed to the decoder, `SizeOfImage`, their ratio, the
//! overlapping `.pdata` entries and the time. It uses only APIs that existed
//! before R13, so the same file compiles at an older revision. It is
//! `#[ignore]`d: it compares nothing by itself, and a checked-in digest would
//! go stale at the next Windows update.
//!
//! # How to compare two revisions
//!
//! 1. Check the base out apart, e.g. `git worktree add --detach D:\base <rev>`.
//! 2. Copy this file and `rdex/tests/host_files/` (std only, task HOSTREAD)
//!    into it.
//! 3. In each tree, with a **separate target directory** per revision:
//!    `R13_DIGEST_OUT=<file> cargo test --release -p rdex --test pointer_tables_decode_digest -- --ignored --nocapture`
//!    and again with `--no-default-features --features serde`.
//! 4. `diff` the digest columns: identical lines mean identical output.
//!
//! The ratio column is the measurement behind
//! `rdex::limits::MAX_DECODE_BYTES_PER_IMAGE_BYTE`.

mod host_files;

use std::path::PathBuf;
use std::time::Instant;

use rdex::PeRuntimeFunction;
use rdex::diagnostics::Diagnostics;
use rdex::pe_image::PeImage;
use rdex::pointer_tables::pointer_tables_with_diagnostics;

/// FNV-1a over the bytes of `text`.
fn fnv(text: &str) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in text.bytes() {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    hash
}

/// The summary's decode clause (`, N byte(s) of code decoded for them of a
/// decode budget of M bytes (…)`), cut out: it is what R13 added, and it
/// states the budget, which R13 changed on purpose.
fn without_decode_clause(message: &str) -> String {
    let Some(at) = message.find(" byte(s) of code decoded for them") else {
        return message.to_string();
    };
    let start = message[..at].rfind(", ").expect("a clause after a comma");
    let end = at + message[at..].find("), ").expect("the clause's close") + 1;
    format!("{}{}", &message[..start], &message[end..])
}

/// The bytes decoded, from the summary; 0 before the counter existed.
fn decoded(diagnostics: &Diagnostics) -> u64 {
    diagnostics
        .iter()
        .find(|d| d.code == "PE0064")
        .and_then(|d| {
            let (before, _) = d.message.split_once(" byte(s) of code decoded for them")?;
            before.rsplit(' ').next()?.parse().ok()
        })
        .unwrap_or(0)
}

fn render(diagnostics: &Diagnostics) -> String {
    diagnostics
        .iter()
        .map(|d| {
            format!(
                "{} {:?} {} {}\n",
                d.code,
                d.severity,
                d.subject,
                without_decode_clause(&d.message)
            )
        })
        .collect()
}

/// The largest Chromium image on this host (as `cancel_latency.rs` finds it).
fn chromium() -> Option<PathBuf> {
    if let Some(path) = std::env::var_os("RDEX_CANCEL_CHROMIUM") {
        return Some(PathBuf::from(path));
    }
    let roots = [
        ("C:/Program Files (x86)/Microsoft/EdgeCore", "msedge.dll"),
        (
            "C:/Program Files (x86)/Microsoft/Edge/Application",
            "msedge.dll",
        ),
        (
            "C:/Program Files (x86)/Microsoft/EdgeWebView/Application",
            "msedge.dll",
        ),
        ("C:/Program Files/Google/Chrome/Application", "chrome.dll"),
    ];
    let mut found: Vec<(u64, PathBuf)> = Vec::new();
    for (root, file) in roots {
        let Ok(versions) = std::fs::read_dir(root) else {
            continue;
        };
        for version in versions.flatten() {
            let path = version.path().join(file);
            if let Ok(meta) = std::fs::metadata(&path) {
                found.push((meta.len(), path));
            }
        }
    }
    found.into_iter().max().map(|(_, path)| path)
}

/// `.pdata` entries whose `BeginAddress` lies inside the previous entry.
fn overlaps(pdata: &[PeRuntimeFunction]) -> usize {
    pdata.windows(2).filter(|w| w[1].begin < w[0].end).count()
}

/// An x86 image's caller ranges, as a caller without `.pdata` builds them:
/// from each function start of the function map to the next.
fn x86_ranges(image: &PeImage) -> Vec<PeRuntimeFunction> {
    let map = rdex::function_map::FunctionMap::of(image, None);
    let starts: Vec<u32> = map.functions().iter().map(|f| f.start).collect();
    starts
        .windows(2)
        .map(|w| PeRuntimeFunction {
            begin: w[0],
            end: w[1],
            unwind_info: 0,
        })
        .collect()
}

/// Which door a line of the digest took.
enum Door {
    File,
    Uncapped,
    Memory,
}

#[test]
#[ignore = "cross-revision evidence, run by hand: see the module doc"]
fn digest_of_the_pointer_tables_and_their_decode_work() {
    let mut paths: Vec<PathBuf> = vec![
        PathBuf::from("C:/Windows/System32/mshtml.dll"),
        PathBuf::from("C:/Windows/SysWOW64/mshtml.dll"),
    ];
    paths.extend(chromium());
    let mut out = String::new();
    for path in paths {
        let file = match host_files::read(&path) {
            Ok(file) => file,
            Err(failure) if failure.is_absent() => {
                eprintln!("not on this host: {failure}");
                continue;
            }
            Err(failure) => panic!("this host cannot read {failure}"),
        };
        let image = PeImage::load(&file).unwrap_or_else(|e| panic!("{}: {e:#}", path.display()));
        let pdata = rdex::read_pe_exception_directory(&image).unwrap_or_default();
        let is_64 = !pdata.is_empty();
        let doors: Vec<(&str, Vec<PeRuntimeFunction>)> = if is_64 {
            vec![
                ("no functions", Vec::new()),
                (".pdata functions", pdata.clone()),
            ]
        } else {
            vec![
                ("no functions", Vec::new()),
                ("function-map ranges", x86_ranges(&image)),
            ]
        };
        // And the empty door without the absolute ceiling, for the ratio:
        // `msedge.dll` reaches `MAX_DECODE_BYTES_PER_IMAGE` (256 MiB) under
        // it, so its capped count says what the ceiling is, not what the
        // image needs. Then the memory door (fix round 1, review M-3).
        let doors = doors
            .into_iter()
            .map(|(door, functions)| (door, functions, Door::File));
        let doors = doors.chain([
            (
                "no functions, no absolute ceiling",
                Vec::new(),
                Door::Uncapped,
            ),
            ("memory, no functions", Vec::new(), Door::Memory),
        ]);
        for (door, functions, kind) in doors {
            let started = Instant::now();
            let result = match kind {
                Door::Uncapped => rdex::pointer_tables::pointer_tables_with_budgets(
                    &image,
                    &functions,
                    u64::MAX,
                    rdex::limits::MAX_POINTER_TABLE_SLOTS_PER_IMAGE,
                ),
                Door::File => pointer_tables_with_diagnostics(&image, None, &functions),
                Door::Memory => rdex::pointer_tables::pointer_tables_from_memory_with_diagnostics(
                    &image.as_memory(),
                    image.base(),
                    None,
                    &functions,
                ),
            };
            let elapsed = started.elapsed();
            let (tables, diagnostics) = match &result {
                Ok((tables, diagnostics)) => (format!("{tables:#?}"), render(diagnostics)),
                Err(error) => (format!("{error:#} {error:?}"), String::new()),
            };
            let bytes = result.as_ref().map_or(0, |(_, d)| decoded(d));
            let size = image.size_of_image();
            let line = format!(
                "{} [{door}] tables {:016x} {} diagnostics {:016x} {} | decoded {bytes} of SizeOfImage {size} = {:.4} | .pdata {} entries, {} overlapping | {elapsed:.2?}\n",
                path.display(),
                fnv(&tables),
                tables.len(),
                fnv(&diagnostics),
                diagnostics.len(),
                bytes as f64 / size as f64,
                pdata.len(),
                overlaps(&pdata),
            );
            eprint!("{line}");
            out.push_str(&line);
        }
    }
    if let Ok(target) = std::env::var("R13_DIGEST_OUT") {
        std::fs::write(&target, out).unwrap_or_else(|error| panic!("{target}: {error}"));
    }
}
