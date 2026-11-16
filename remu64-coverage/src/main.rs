//! Measure remu64's instruction coverage against real shipped binaries.
//!
//! ```text
//! cargo xtask coverage                       # the checked-in reference sample
//! cargo xtask coverage -- C:/Windows/System32/ntdll.dll
//! cargo xtask coverage -- @some/other.list
//! ```
//!
//! # What this answers, and why it had to become a command
//!
//! `docs/plans/production.md` quotes a coverage figure taken over 59 shipped
//! Windows binaries. Until this crate existed, the only evidence for it was the
//! sentence itself: the tool that produced it lived in a scratch directory and
//! the numbers could not be re-taken, so nobody could tell whether the figure
//! was still true, and nobody could show a handler landing and the number
//! moving. It is a command now for that second reason as much as the first.
//!
//! # The method, in three phases
//!
//! **A. Find real code.** Each binary's PE headers are parsed by hand (see
//! [`pe`]) and its executable sections disassembled with the same `iced-x86` the
//! engine decodes with — the same crate, so a disagreement about what an
//! encoding *is* can never be mistaken for a disagreement about whether remu64
//! implements it. Every x64 image gets **two** sweeps: a linear one over whole
//! sections, and a *function-scoped* one driven by the `.pdata` exception
//! directory. Where `.pdata` exists the function-scoped sweep is the one that
//! counts, because a linear sweep decodes jump tables and alignment padding as
//! instructions and every one of those lands in the denominator. 32-bit images
//! have no `.pdata` and are swept linearly, which is why their numbers carry
//! more noise and are reported separately rather than pooled.
//!
//! ## How much noise, measured — read this before ranking work by the 32-bit tail
//!
//! "More noise" was an adjective until X3 measured it, and the number is large
//! enough to change decisions. Each 32-bit image was re-swept by **recursive
//! descent from its export directory and entry point** — every seed a symbol the
//! linker published — and every site the linear sweep reports was classified
//! against what that anchored decode found at the same byte:
//!
//! * **23.33%** of all 32.3 M linearly-swept instructions are also anchored
//!   instruction starts (7,529,689 of 32,278,799). That is the baseline: an
//!   exports-only anchor has low recall, because most functions in a DLL are
//!   reached only through vtables and indirect calls.
//! * Across the **172 rows of the 32-bit tail this tool prints** — the encodings
//!   that halt the guest — only **0.73%** of the 53,642 sites are anchored (390;
//!   243 after excluding instructions that begin inside a relocated dword). If
//!   the tail were ordinary code, ~12,514 would be.
//!
//! **So the 32-bit tail is over-counted by roughly 32x and is essentially all
//! data.** `BOUND` — 24,210 sites in 41 of 43 files, once the broadest apparent
//! gap in the tree — keeps 253 of them under anchoring; `HLT` appears in 40 of
//! 43 user-mode DLLs, which was never possible. The mechanism is *not* the
//! decoder losing synchronisation: starting the sweep at +0/+1/+2/+3 moves the
//! totals by 83 instructions in 32.5 M, because x86 re-synchronises within a few
//! bytes, and the anchored and linear decodes disagree about an instruction
//! boundary 235 times in 32.3 M. The mechanism is that a 32-bit MSVC image keeps
//! **switch jump tables, literal pools and shared data blobs inside `.text`**. An
//! absolute code address in an image based at `0x10000000` is stored as e.g.
//! `46 79 62 10`, so a sweep that lands on the `62` reads `bound edx, [eax]` and
//! does it again four bytes later. `62`, `C4` and `C5` are `BOUND`, `LES` and
//! `LDS`; those counts measure how much table data happens to point at pages
//! `0x1062xxxx`, `0x10C4xxxx` and `0x10C5xxxx`, which has no relationship to the
//! ISA at all.
//!
//! This tool still sweeps 32-bit images linearly, and that is a decision rather
//! than an omission: anchoring has 23.33% recall, so computing the headline
//! percentages over it would under-report real gaps, and seeding additionally
//! from base relocations re-imports the noise wholesale — a reloc-seeded descent
//! recovers 25,551 of the 36,153 `BOUND`/`LES`/`LDS` sites, by falling through
//! past non-returning calls straight into the tables that follow them. What is
//! cheap and honest is to print the discount beside the tail, which
//! [`report::render_tally`] does. See
//! `docs/research/2026-09-02-real-binary-coverage.md` §3.3a for the method.
//!
//! **B. Ask the engine, by running it.** For every distinct encoding seen, the
//! *real bytes out of the binary* are written into an [`Engine`](remu64::Engine)
//! and executed for one instruction. Nothing reads `engine.rs`: every attempt in
//! this project's history to state what the emulator supports by reading its
//! dispatch table was wrong, and not marginally. The classification of what
//! comes back is [`probe::Class`] — `tests/isa_surface.rs`'s four outcomes,
//! term for term, because two tools in one repository must not classify the same
//! thing into two vocabularies.
//!
//! **One sample per encoding, not every shape.** `Counts::feed` keeps the
//! *first* byte sequence it sees for a given `Code`; `Counts::merge` keeps the
//! first across binaries, in the order the sample list names them; and `probe`
//! classifies that one sample. So this tool has the same property
//! `tests/isa_surface.rs` documents for its own synthesised probe — one operand
//! shape per `Code`, and whatever this tool says about a `Code` is a claim about
//! that one shape. It is a *narrower* limit than the synthesised probe's: the
//! shape here comes from real shipped code rather than a canonical form this
//! tool built, so a memory-destination form some binary actually uses will be
//! the one probed. But it is not absent, and `tests/isa_surface.rs`'s "One
//! shape per `Code`" section is the other half of the same argument, kept
//! discoverable from either end.
//!
//! One consequence follows from *which* shape gets kept. `rank_missing`'s
//! ordering is deliberately independent of input order, and
//! `report::the_order_does_not_depend_on_the_input_order` tests exactly that —
//! but *sample selection* is not independent of it: re-ordering
//! `samples/deep64.list` could, in principle, hand `feed` a different first
//! sample for some `Code` and move it between classes. So this crate's
//! determinism claim is "same list, same order", not merely "same list".
//!
//! **C. Roll it up per function.** The `.pdata` extents are swept a second time
//! to answer the question a user of the emulator actually has: not "what
//! fraction of instructions works" but "would this function get to the end". One
//! unimplemented encoding anywhere in a function halts it, so the function-level
//! rate is much harsher than the instruction-level one and much more useful.
//!
//! # What the numbers are, and are not
//!
//! Everything here is **static** frequency: how often an encoding appears in the
//! image, not how often it executes. A hot loop and a cold error path weigh the
//! same. That makes these numbers a good measure of *surface* — will something
//! in this binary halt the emulator — and a bad measure of dynamic coverage.
//!
//! And "executes" is a claim about dispatch, never about correctness: it means a
//! handler ran and the guest did not halt. Whether the handler computed the
//! right answer is `tests/differential/`'s question, and keeping the two apart
//! is deliberate.
//!
//! # Why a missing input is a failure and not a skip
//!
//! The sample lists name absolute paths on a Windows host. If four of them are
//! not present, a tool that shrugged would print a coverage percentage over 55
//! binaries under a heading that says 59 — the exact shape of quiet wrongness
//! this project's gate exists to remove. So an absent path is a loud, non-zero
//! exit naming every one of them. Entries whose absence is *expected* on some
//! hosts are marked `?` in the list and are still reported, by name, as skipped.

#![forbid(unsafe_code)]

mod imports;
mod pe;
mod peb;
mod probe;
mod report;

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Instant;

use iced_x86::{Code, Decoder, DecoderOptions, Instruction};

use probe::{Anomaly, Class};
use report::{Counts, FileStat};

/// The reference sample, run when no arguments are given.
const DEFAULT_LISTS: [&str; 2] = ["samples/deep64.list", "samples/deep32.list"];

/// One line of a sample list, resolved.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Entry {
    path: PathBuf,
    /// Marked `?`: absence is expected on some hosts and is reported rather
    /// than fatal.
    optional: bool,
    /// The line as written, for the message when the path is not there.
    raw: String,
}

/// Parse a sample list.
///
/// `#` comments and blank lines are dropped. A leading `?` marks an entry whose
/// absence is expected on some hosts. A relative path is resolved against
/// `base` — the repository root — so a list can name something the repo itself
/// builds without hard-coding one developer's drive letter.
fn parse_list(text: &str, base: &Path) -> Vec<Entry> {
    let mut out = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (optional, rest) = match line.strip_prefix('?') {
            Some(rest) => (true, rest.trim()),
            None => (false, line),
        };
        if rest.is_empty() {
            continue;
        }
        let candidate = Path::new(rest);
        let path = if candidate.is_absolute() {
            candidate.to_path_buf()
        } else {
            base.join(candidate)
        };
        out.push(Entry {
            path,
            optional,
            raw: line.to_string(),
        });
    }
    out
}

/// The repository root: this crate's manifest directory is a member of the
/// workspace, so its parent is the root. `CARGO_MANIFEST_DIR` is baked in at
/// compile time, which means the binary finds its samples whether it was
/// launched by `cargo run`, by `cargo xtask coverage`, or by hand out of
/// `target/release`.
fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("the crate directory is a workspace member and has a parent")
        .to_path_buf()
}

fn usage() {
    eprintln!(
        "usage: cargo xtask coverage [--] [--imports | --peb] [PATH | @LISTFILE]...\n\
         \n\
         --imports [--have NAME,NAME,...]\n\
         \n\
         --imports measures a different question over the same sample: which\n\
         Windows API functions shipped code actually *calls*, counted as call\n\
         sites in anchored code rather than entries in an import table, plus\n\
         how much API surface stands between calling one exported function and\n\
         its completing. `--have` names the APIs that are already implemented,\n\
         so the run also reports the fraction of entry points that never meet\n\
         one that is not. See `imports.rs`.\n\
         \n\
         --peb measures a third question over the same sample: which TEB and\n\
         PEB fields shipped code actually dereferences, ranked by sites and by\n\
         binaries. It is what sizes rdex's synthetic PEB — see `peb.rs` and\n\
         production plan item X8.\n\
         \n\
         With no arguments, measures the checked-in reference sample:\n\
         \x20 remu64-coverage/samples/deep64.list  (x64 System32 + toolchain)\n\
         \x20 remu64-coverage/samples/deep32.list  (SysWOW64)\n\
         \n\
         A bare PATH is one binary. `@LISTFILE` is a newline-separated list of\n\
         paths; `#` comments and blank lines are ignored and a leading `?` marks\n\
         an entry whose absence is expected on some hosts.\n\
         \n\
         Any other absent path is a failure, not a skip: a coverage number\n\
         quietly taken over fewer binaries than its heading claims is the thing\n\
         this command exists to prevent."
    );
}

/// Expand the command line into the list of entries to measure.
fn entries_from_args(args: &[String], root: &Path) -> Result<Vec<Entry>, String> {
    let mut entries = Vec::new();
    if args.is_empty() {
        for list in DEFAULT_LISTS {
            let path = root.join("remu64-coverage").join(list);
            let text = std::fs::read_to_string(&path).map_err(|e| {
                format!(
                    "cannot read the default sample list {}: {e}",
                    path.display()
                )
            })?;
            entries.extend(parse_list(&text, root));
        }
        return Ok(entries);
    }
    for arg in args {
        match arg.strip_prefix('@') {
            Some(list) => {
                let text = std::fs::read_to_string(list)
                    .map_err(|e| format!("cannot read the list file {list}: {e}"))?;
                entries.extend(parse_list(&text, root));
            }
            None => entries.push(Entry {
                path: PathBuf::from(arg),
                optional: false,
                raw: arg.clone(),
            }),
        }
    }
    Ok(entries)
}

/// Everything phase A learned about one binary, minus its bytes — those are
/// re-read in phase C rather than held, so the whole corpus does not have to fit
/// in memory at once.
struct Scanned {
    path: PathBuf,
    name: String,
    bitness: u32,
    /// The linear sweep, always taken; reported per binary as the noise floor.
    linear: Counts,
    /// The `.pdata`-scoped sweep. Empty for images without an exception
    /// directory.
    scoped: Counts,
    functions: Vec<(u32, u32)>,
}

impl Scanned {
    /// The sweep the numbers are taken from: function-scoped where the compiler
    /// told us where the functions are, linear where it did not.
    fn base(&self) -> &Counts {
        if self.functions.is_empty() {
            &self.linear
        } else {
            &self.scoped
        }
    }
}

fn sweep(bitness: u32, data: &[u8], ip: u64, counts: &mut Counts) {
    let mut decoder = Decoder::with_ip(bitness, data, ip, DecoderOptions::NONE);
    let mut inst = Instruction::default();
    while decoder.can_decode() {
        let start = decoder.position();
        decoder.decode_out(&mut inst);
        let end = decoder.position();
        counts.feed(&inst, &data[start..end]);
    }
}

fn scan(entry: &Entry) -> Result<Scanned, String> {
    let bytes = std::fs::read(&entry.path)
        .map_err(|e| format!("{}: cannot read: {e}", entry.path.display()))?;
    let image = pe::parse_pe(&bytes).ok_or_else(|| {
        format!(
            "{}: not a PE32/PE32+ image for x86 or x86-64. It was listed as part of \
             the sample, so dropping it would shrink the denominator behind the \
             reported percentage without saying so.",
            entry.path.display()
        )
    })?;

    let mut linear = Counts::default();
    for (ip, data) in image.exec_ranges(&bytes) {
        sweep(image.bitness, data, ip, &mut linear);
    }

    let functions = pe::pdata_functions(&image, &bytes);
    let mut scoped = Counts::default();
    for (begin, end) in &functions {
        if let Some(raw) = image.at_rva(&bytes, *begin, end - begin) {
            sweep(
                image.bitness,
                raw,
                image.image_base + *begin as u64,
                &mut scoped,
            );
        }
    }

    Ok(Scanned {
        path: entry.path.clone(),
        name: entry
            .path
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| entry.path.display().to_string()),
        bitness: image.bitness,
        linear,
        scoped,
        functions,
    })
}

/// Sweep one binary's functions again, this time asking whether each function
/// contains anything that halts.
fn count_halting_functions(
    scanned: &Scanned,
    halts: &dyn Fn(Code) -> bool,
) -> Result<usize, String> {
    if scanned.functions.is_empty() {
        return Ok(0);
    }
    let bytes = std::fs::read(&scanned.path)
        .map_err(|e| format!("{}: cannot re-read: {e}", scanned.path.display()))?;
    let image = pe::parse_pe(&bytes)
        .ok_or_else(|| format!("{}: changed under us mid-run", scanned.path.display()))?;
    let mut bad = 0usize;
    let mut inst = Instruction::default();
    for (begin, end) in &scanned.functions {
        let Some(raw) = image.at_rva(&bytes, *begin, end - begin) else {
            continue;
        };
        let mut decoder = Decoder::with_ip(
            image.bitness,
            raw,
            image.image_base + *begin as u64,
            DecoderOptions::NONE,
        );
        while decoder.can_decode() {
            decoder.decode_out(&mut inst);
            if inst.is_invalid() {
                continue;
            }
            if halts(inst.code()) {
                bad += 1;
                break;
            }
        }
    }
    Ok(bad)
}

/// Resolve the sample into the files that are actually present, failing loudly
/// on an absent mandatory entry for the reason `usage` gives.
fn resolve(entries: Vec<Entry>) -> Result<(Vec<Entry>, Vec<Entry>), String> {
    let mut present = Vec::new();
    let mut skipped = Vec::new();
    let mut absent = Vec::new();
    for entry in entries {
        if entry.path.is_file() {
            present.push(entry);
        } else if entry.optional {
            skipped.push(entry);
        } else {
            absent.push(entry);
        }
    }
    if !absent.is_empty() {
        let mut message = format!(
            "{} of the sample's paths do not exist on this host:\n",
            absent.len()
        );
        for entry in &absent {
            message.push_str(&format!("  - {}\n", entry.path.display()));
        }
        message.push_str(
            "\nThis is a failure and not a skip on purpose. Measuring the rest would \
             print a percentage under a heading that names a sample it was not taken \
             over. Mark an entry `?` in the list if its absence is expected on some \
             hosts; it will then be reported as skipped by name.",
        );
        return Err(message);
    }
    Ok((present, skipped))
}

/// What the import measurement accumulates for one *function name*.
///
/// Keyed by name and not by `dll!name` deliberately. Windows resolves
/// `EnterCriticalSection` through `kernel32.dll`, `ntdll.dll` and a dozen
/// `api-ms-win-core-*` API-set stubs depending on which SDK the caller was
/// built against, and ranking those as separate rows would split one shim's
/// constituency across a dozen lines. `rdex`'s own registry is keyed by the
/// bare name too (`winapi::mod.rs` upper-cases and looks up), so this grouping
/// is the one a shim actually serves.
#[derive(Default)]
struct ImportAgg {
    /// Binaries whose import *table* names it.
    table_files: BTreeSet<usize>,
    /// Binaries with at least one anchored call site through it.
    call_files: BTreeSet<usize>,
    /// Anchored call sites, summed over the sample.
    sites: u64,
    /// Byte-scan sites — the credulous upper bound the recall is taken against.
    scan_sites: u64,
    /// `mov reg, [slot]` positions: uncounted calls, bounded.
    reg_load_sites: u64,
    /// Byte-scan positions that are the `jmp` (thunk) shape.
    thunk_positions: u64,
    /// Exported entry points that reach it at call depth ≤ 0, 1, 2, 3.
    reached_by_depth: [u64; 4],
    /// The DLLs it was imported from, so an API-set name is visible.
    dlls: BTreeSet<String>,
}

/// The key one import is ranked under.
///
/// The bare name for a named import — that is what a shim is written against
/// and what `rdex`'s registry looks up. An *ordinal* import has no name, so
/// `#6` from `ws2_32.dll` and `#6` from `oleaut32.dll` are unrelated functions;
/// leaving them un-qualified merged thirty-eight binaries' unrelated ordinals
/// into a single row that ranked fifteenth by call sites.
fn rank_key(imp: &imports::Import) -> String {
    if imp.name.starts_with('#') {
        format!("{}!{}", imp.dll, imp.name)
    } else {
        imp.name.clone()
    }
}

/// Per-bitness totals for the method's own error bars.
#[derive(Default)]
struct RecallTotals {
    files: usize,
    anchored_inst: u64,
    linear_inst: u64,
    /// Sites straight through an IAT slot.
    direct: u64,
    /// Sites through a `jmp [__imp_Foo]` thunk.
    thunk: u64,
    /// Byte-scan sites — a superset of `direct` alone.
    scan: u64,
    /// How many of those the anchored decode also found.
    scan_found: u64,
    /// The control: sites reported against a decoy IAT. Must be zero.
    decoy: u64,
    /// `mov reg, [slot]` positions: the size of the uncounted third call form.
    reg_load: u64,
}

/// TEB/PEB field measurement over the sample. `cargo run -p remu64-coverage -- --peb`.
///
/// The question it answers is production item **X8**'s: which PEB fields does
/// shipped code actually reach, so that a synthetic PEB is sized to what is
/// read rather than to what the structure contains. See [`peb`].
fn run_peb(args: &[String]) -> Result<ExitCode, String> {
    let root = repo_root();
    let entries = entries_from_args(args, &root)?;
    if entries.is_empty() {
        return Err("nothing to measure: the sample is empty".to_string());
    }
    let (present, skipped) = resolve(entries)?;

    println!("# remu64 TEB/PEB field measurement");
    println!("binaries measured : {}", present.len());
    println!("binaries skipped  : {}", skipped.len());
    for entry in &skipped {
        println!("  skipped: {}", entry.raw);
    }
    println!();

    let started = Instant::now();
    let mut per_width: BTreeMap<u32, peb::Tally> = BTreeMap::new();
    let mut unreadable: Vec<String> = Vec::new();

    for entry in &present {
        let bytes = match std::fs::read(&entry.path) {
            Ok(bytes) => bytes,
            Err(error) => {
                unreadable.push(format!("{}: {error}", entry.path.display()));
                continue;
            }
        };
        match peb::measure_file(&bytes) {
            Some((bitness, tally, had_bytes)) => {
                per_width
                    .entry(bitness)
                    .or_default()
                    .absorb(&tally, had_bytes);
            }
            None => unreadable.push(format!(
                "{}: not a PE this tool can parse",
                entry.path.display()
            )),
        }
    }

    // Unreadable inputs are the "could not measure" bucket, and a measurement
    // that quietly drops one is the failure this whole crate's absent-path rule
    // exists to prevent. Report every one, and exit non-zero.
    if !unreadable.is_empty() {
        println!("## could not be measured ({})", unreadable.len());
        for line in &unreadable {
            println!("  - {line}");
        }
        println!();
    }

    for (bitness, tally) in &per_width {
        println!("## {bitness}-bit sample");
        println!("  images                       : {}", tally.images);
        println!(
            "  images with no exec bytes    : {}",
            tally.images_without_executable_bytes
        );
        println!(
            "  images reaching the PEB      : {} ({:.1}%)",
            tally.images_reaching_the_peb,
            100.0 * tally.images_reaching_the_peb as f64 / tally.images.max(1) as f64
        );
        println!(
            "  PEB pointer loads            : {}",
            tally.peb_pointer_loads
        );
        println!();

        for (title, fields) in [
            ("PEB fields, by sites", &tally.peb_fields),
            ("PEB_LDR_DATA fields, by sites", &tally.ldr_fields),
            ("TEB fields, by sites", &tally.teb_fields),
        ] {
            let mut ranked: Vec<(u64, (usize, usize))> =
                fields.iter().map(|(k, v)| (*k, *v)).collect();
            ranked.sort_by(|a, b| b.1.0.cmp(&a.1.0).then(a.0.cmp(&b.0)));
            println!("  ### {title}");
            if ranked.is_empty() {
                println!("    (none)");
            }
            for (offset, (sites, images)) in ranked.iter().take(24) {
                let name = peb::peb_field_name(*bitness, *offset).unwrap_or("?");
                println!("    {offset:#06x}  {sites:>6} sites  {images:>3} images  {name}");
            }
            if ranked.len() > 24 {
                println!("    ... and {} more offsets", ranked.len() - 24);
            }
            println!();
        }
    }

    println!("measured in {:.1}s", started.elapsed().as_secs_f64());

    // The zero-cap on "could not measure". A binary this tool could not read,
    // or one whose executable sections produced no bytes to decode, contributes
    // nothing to the ranking — and a ranking quietly taken over fewer binaries
    // than its heading claims is the failure this whole crate's absent-path rule
    // exists to prevent. Both buckets are printed above; here they decide the
    // exit code.
    let unmeasurable: usize = per_width
        .values()
        .map(|tally| tally.images_without_executable_bytes)
        .sum();
    if unreadable.is_empty() && unmeasurable == 0 {
        Ok(ExitCode::SUCCESS)
    } else {
        eprintln!(
            "\ncoverage: {} binaries could not be read and {unmeasurable} produced no decodable \
             executable bytes; the ranking above was taken over fewer binaries than its heading \
             names",
            unreadable.len()
        );
        Ok(ExitCode::FAILURE)
    }
}

/// Import call-site measurement over the sample. `cargo xtask coverage --imports`.
fn run_imports(args: &[String]) -> Result<ExitCode, String> {
    const MAX_DEPTH: usize = 3;
    /// Entry points per binary in the depth measurement. The whole export
    /// table of `mshtml.dll` is tens of thousands of functions and the profile
    /// converges long before that; the cap is reported, never silent.
    const ENTRY_CAP: usize = 1500;
    const BFS_BUDGET: usize = 20_000;

    let root = repo_root();
    // `--have a,b,c` names the shims that already exist, so the run can report
    // what they buy rather than only what is popular.
    let mut have_names: BTreeSet<String> = BTreeSet::new();
    let mut rest: Vec<String> = Vec::new();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.strip_prefix("--have=") {
            Some(list) => have_names.extend(list.split(',').map(str::to_string)),
            None if a == "--have" => {
                let Some(list) = it.next() else {
                    return Err("--have needs a comma-separated list of function names".to_string());
                };
                have_names.extend(list.split(',').map(str::to_string));
            }
            None => rest.push(a.clone()),
        }
    }
    let entries = entries_from_args(&rest, &root)?;
    if entries.is_empty() {
        return Err("nothing to measure: the sample is empty".to_string());
    }
    let (present, skipped) = resolve(entries)?;

    println!("# remu64 Windows-API call-site measurement");
    println!("binaries measured : {}", present.len());
    println!("binaries skipped  : {}", skipped.len());
    for entry in &skipped {
        println!("  skipped: {}", entry.raw);
    }
    println!();

    let started = Instant::now();
    let mut agg: BTreeMap<String, ImportAgg> = BTreeMap::new();
    let mut per_bits: BTreeMap<u32, RecallTotals> = BTreeMap::new();
    // Distinct imports reached at each depth, one row per entry point.
    let mut depth_rows: Vec<[usize; MAX_DEPTH + 1]> = Vec::new();
    let mut entry_points = 0u64;
    let mut capped_walks = 0u64;
    let mut functions_walked = 0u64;
    let mut dangling_edges = 0u64;
    // Distinct *functions* reached, one row per entry point — the sanity check
    // on the depth figure. A small import count is only good news if the walk
    // really visited code.
    let mut fn_rows: Vec<u64> = Vec::new();
    // One row per entry point: the interned keys of every import it reaches
    // within `MAX_DEPTH` calls. This is what turns a ranking into an answer —
    // "with these shims, what fraction of functions never meet one that is
    // missing" is a question about *sets*, and no per-function popularity
    // column can answer it.
    let mut intern: BTreeMap<String, u32> = BTreeMap::new();
    let mut reached: Vec<Vec<u32>> = Vec::new();
    let mut binaries: Vec<String> = Vec::new();

    for (index, entry) in present.iter().enumerate() {
        let bytes = std::fs::read(&entry.path)
            .map_err(|e| format!("{}: cannot read: {e}", entry.path.display()))?;
        let image = pe::parse_pe(&bytes).ok_or_else(|| {
            format!(
                "{}: not a PE32/PE32+ image for x86 or x86-64",
                entry.path.display()
            )
        })?;
        let scan = imports::scan(&image, &bytes);
        let name = entry
            .path
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| entry.path.display().to_string());

        let mut sites_per_import: BTreeMap<usize, u64> = BTreeMap::new();
        for s in &scan.sites {
            *sites_per_import.entry(s.import).or_default() += 1;
        }
        for (i, imp) in scan.imports.iter().enumerate() {
            let a = agg.entry(rank_key(imp)).or_default();
            a.table_files.insert(index);
            a.dlls.insert(imp.dll.clone());
            a.scan_sites += scan.scan_per_import.get(i).copied().unwrap_or(0);
            a.reg_load_sites += scan.reg_load_per_import.get(i).copied().unwrap_or(0);
            a.thunk_positions += scan.thunk_per_import.get(i).copied().unwrap_or(0);
            if let Some(&n) = sites_per_import.get(&i) {
                a.call_files.insert(index);
                a.sites += n;
            }
        }

        // Depth: from each exported function, how much API surface stands
        // between "call this" and "it completes"?
        let mut exports = scan.exports.clone();
        // An EXE publishes no exports at all; its entry point is the only
        // function a caller can name, and leaving it out would drop every
        // `.exe` in the sample out of the depth measurement entirely.
        if image.entry_point != 0 && image.is_exec_rva(image.entry_point) {
            exports.push(image.entry_point);
        }
        exports.sort_unstable();
        exports.dedup();
        let truncated = exports.len() > ENTRY_CAP;
        if truncated {
            exports.truncate(ENTRY_CAP);
        }
        for &e in &exports {
            let (per_depth, walk) = imports::depth_profile(&scan.funcs, e, MAX_DEPTH, BFS_BUDGET);
            if walk.capped {
                capped_walks += 1;
            }
            functions_walked += walk.functions;
            dangling_edges += walk.dangling;
            entry_points += 1;
            let mut row = [0usize; MAX_DEPTH + 1];
            let mut running = 0usize;
            let mut needs: Vec<u32> = Vec::new();
            for d in 0..=MAX_DEPTH {
                running += per_depth[d].len();
                row[d] = running;
                // `depth_profile` reports each import once, at the shallowest
                // depth that reaches it, so crediting `d..=MAX_DEPTH` here is
                // what makes the columns cumulative.
                for &i in &per_depth[d] {
                    let key = rank_key(&scan.imports[i]);
                    let next = intern.len() as u32;
                    needs.push(*intern.entry(key.clone()).or_insert(next));
                    let a = agg.entry(key).or_default();
                    for reached in &mut a.reached_by_depth[d..=MAX_DEPTH] {
                        *reached += 1;
                    }
                }
            }
            needs.sort_unstable();
            needs.dedup();
            reached.push(needs);
            depth_rows.push(row);
            fn_rows.push(walk.functions);
        }

        let r = per_bits.entry(image.bitness).or_default();
        r.files += 1;
        r.anchored_inst += scan.anchored_instructions;
        r.linear_inst += scan.linear_instructions;
        r.direct += scan.sites.iter().filter(|s| !s.via_thunk).count() as u64;
        r.thunk += scan.sites.iter().filter(|s| s.via_thunk).count() as u64;
        r.scan += scan.recall.scan_sites;
        r.scan_found += scan.recall.scan_sites_anchored;
        r.decoy += scan.recall.decoy_sites;
        r.reg_load += scan.recall.reg_load_sites;

        eprintln!(
            "{name} ({}-bit): {} imports, {} anchored sites, {} byte-scan sites, \
             {} anchored inst / {} linear, {} exports{}",
            image.bitness,
            scan.imports.len(),
            scan.sites.len(),
            scan.recall.scan_sites,
            scan.anchored_instructions,
            scan.linear_instructions,
            scan.exports.len(),
            if truncated {
                " (entry points capped)"
            } else {
                ""
            }
        );
        binaries.push(name);
    }

    println!("## Method recall, measured");
    println!(
        "{:<6} {:>5} {:>14} {:>14} {:>8} {:>10} {:>9} {:>10} {:>8} {:>7}",
        "bits",
        "files",
        "anchored inst",
        "linear inst",
        "inst-rec",
        "direct",
        "thunk",
        "byte-scan",
        "site-rec",
        "decoy",
    );
    for (bits, r) in &per_bits {
        println!(
            "{:<6} {:>5} {:>14} {:>14} {:>7.2}% {:>10} {:>9} {:>10} {:>7.2}% {:>7}",
            bits,
            r.files,
            r.anchored_inst,
            r.linear_inst,
            100.0 * r.anchored_inst as f64 / r.linear_inst.max(1) as f64,
            r.direct,
            r.thunk,
            r.scan,
            100.0 * r.scan_found as f64 / r.scan.max(1) as f64,
            r.decoy
        );
    }
    for (bits, r) in &per_bits {
        println!(
            "{bits}-bit: {} `mov reg,[IAT slot]` positions — the third call form, which this \
             method does not count.",
            r.reg_load
        );
    }
    println!(
        "inst-rec: anchored instruction starts as a fraction of a linear sweep of the same bytes.\n\
         site-rec: byte-scan `FF 15`/`FF 25`-through-an-IAT-slot positions the anchored decode\n\
         \x20         also reached. The byte scan is a superset of the *direct* form only, and\n\
         \x20         includes the shape occurring inside data, so this is a floor, not an estimate.\n\
         decoy:    the control. The same pipeline against IAT addresses displaced 1 MiB clear of\n\
         \x20         the real table: a set whose true count is zero."
    );
    println!();

    let total_files = present.len();
    // The positive control. §3.3a's was a set whose true count is zero; this is
    // its mirror — functions whose true count cannot be zero. A binary that
    // imports `GetProcAddress` resolves symbols, and one that imports `memcpy`
    // copies memory; if either shows no anchored call site, the descent is
    // missing a call form and the whole ranking is worth nothing.
    const MUST_BE_CALLED: [&str; 8] = [
        "GetProcAddress",
        "LoadLibraryExW",
        "memcpy",
        "memset",
        "EnterCriticalSection",
        "HeapAlloc",
        "GetLastError",
        "RtlAllocateHeap",
    ];
    println!("## Positive control: functions whose true call count cannot be zero");
    println!(
        "{:<28} {:>8} {:>8} {:>9} {:>9}",
        "function", "table", "calls", "sites", "movreg"
    );
    for name in MUST_BE_CALLED {
        let Some(a) = agg.get(name) else {
            println!("{name:<28} {:>8} {:>8} {:>9} {:>9}", 0, 0, 0, 0);
            continue;
        };
        println!(
            "{name:<28} {:>8} {:>8} {:>9} {:>9}",
            a.table_files.len(),
            a.call_files.len(),
            a.sites,
            a.reg_load_sites
        );
    }
    println!();

    println!("## Denominators");
    println!(
        "distinct imported function names (import tables) : {}",
        agg.len()
    );
    println!(
        "distinct names with >=1 anchored call site       : {}",
        agg.values().filter(|a| !a.call_files.is_empty()).count()
    );
    println!("entry points walked for the depth profile        : {entry_points}");
    println!("function bodies expanded across those walks      : {functions_walked}");
    println!("call edges with no body in the graph (dangling)  : {dangling_edges}");
    println!("depth walks that hit the budget                  : {capped_walks}");
    {
        let mut col = fn_rows.clone();
        col.sort_unstable();
        let pick = |p: f64| -> u64 {
            if col.is_empty() {
                0
            } else {
                col[(((col.len() - 1) as f64) * p) as usize]
            }
        };
        println!(
            "functions reached per entry point within 3 calls : median {}, p75 {}, p90 {}, p99 {}",
            pick(0.5),
            pick(0.75),
            pick(0.90),
            pick(0.99)
        );
    }
    println!();

    // The shape of the denominator, which is the whole argument against
    // "19 of N done": N is dominated by names one or two binaries import.
    println!(
        "## How the {} names are distributed across the sample",
        agg.len()
    );
    println!("{:<14} {:>12} {:>12}", "in >= N", "by table", "by calls");
    for n in [1usize, 2, 5, 10, 25, 50, 75, 90] {
        println!(
            "{:<14} {:>12} {:>12}",
            n,
            agg.values().filter(|a| a.table_files.len() >= n).count(),
            agg.values().filter(|a| a.call_files.len() >= n).count()
        );
    }
    println!();

    println!("## Depth profile: distinct imports reachable from one exported function");
    println!(
        "{:<10} {:>8} {:>8} {:>8} {:>8} {:>8}",
        "depth", "median", "p75", "p90", "p99", "mean"
    );
    for d in 0..=MAX_DEPTH {
        let mut col: Vec<usize> = depth_rows.iter().map(|r| r[d]).collect();
        col.sort_unstable();
        let pick = |p: f64| -> usize {
            if col.is_empty() {
                0
            } else {
                col[(((col.len() - 1) as f64) * p) as usize]
            }
        };
        let mean = if col.is_empty() {
            0.0
        } else {
            col.iter().sum::<usize>() as f64 / col.len() as f64
        };
        println!(
            "{:<10} {:>8} {:>8} {:>8} {:>8} {:>8.2}",
            format!("<= {d}"),
            pick(0.5),
            pick(0.75),
            pick(0.90),
            pick(0.99),
            mean
        );
    }
    println!();

    let mut rows: Vec<(&String, &ImportAgg)> = agg.iter().collect();

    println!("## Ranked by breadth of *anchored call sites*: binaries that call it");
    println!("`*` marks a name given to `--have`, i.e. already implemented.");
    println!(
        "{:<2}{:<42} {:>6} {:>6} {:>9} {:>9}",
        "", "function", "calls", "table", "sites", "d<=3"
    );
    rows.sort_by(|a, b| {
        b.1.call_files
            .len()
            .cmp(&a.1.call_files.len())
            .then(b.1.sites.cmp(&a.1.sites))
            .then(a.0.cmp(b.0))
    });
    // Every name at least five of the sample's binaries call. Not a top-N: a
    // cut-off by breadth, so that looking up a specific candidate shim does not
    // depend on where an arbitrary limit happened to fall.
    for (name, a) in rows.iter() {
        if a.call_files.len() < 5 {
            break;
        }
        println!(
            "{:<2}{:<42} {:>6} {:>6} {:>9} {:>9}",
            if have_names.contains(*name) { "*" } else { "" },
            truncate(name, 42),
            a.call_files.len(),
            a.table_files.len(),
            a.sites,
            a.reached_by_depth[MAX_DEPTH],
        );
    }
    println!("(of {total_files} binaries)");
    println!();

    println!("## Ranked by total anchored call sites");
    println!(
        "{:<44} {:>9} {:>6} {:>6}",
        "function", "sites", "calls", "table"
    );
    rows.sort_by(|a, b| b.1.sites.cmp(&a.1.sites).then(a.0.cmp(b.0)));
    for (name, a) in rows.iter().take(120) {
        if a.sites == 0 {
            break;
        }
        println!(
            "{:<44} {:>9} {:>6} {:>6}",
            truncate(name, 44),
            a.sites,
            a.call_files.len(),
            a.table_files.len()
        );
    }
    println!();

    println!("## Ranked by depth: entry points that reach it within 3 calls");
    println!("`*` marks a name given to `--have`, i.e. already implemented.");
    println!(
        "{:<2}{:<42} {:>10} {:>10} {:>10} {:>10} {:>6}",
        "", "function", "d<=0", "d<=1", "d<=2", "d<=3", "calls"
    );
    rows.sort_by(|a, b| {
        b.1.reached_by_depth[MAX_DEPTH]
            .cmp(&a.1.reached_by_depth[MAX_DEPTH])
            .then(a.0.cmp(b.0))
    });
    for (name, a) in rows.iter().take(160) {
        if a.reached_by_depth[MAX_DEPTH] == 0 {
            break;
        }
        println!(
            "{:<2}{:<42} {:>10} {:>10} {:>10} {:>10} {:>6}",
            if have_names.contains(*name) { "*" } else { "" },
            truncate(name, 42),
            a.reached_by_depth[0],
            a.reached_by_depth[1],
            a.reached_by_depth[2],
            a.reached_by_depth[3],
            a.call_files.len()
        );
    }
    println!();

    println!("## Ranked by import-table breadth — the number this measurement exists to replace");
    println!(
        "{:<44} {:>6} {:>6} {:>9}",
        "function", "table", "calls", "sites"
    );
    rows.sort_by(|a, b| {
        b.1.table_files
            .len()
            .cmp(&a.1.table_files.len())
            .then(a.0.cmp(b.0))
    });
    for (name, a) in rows.iter().take(80) {
        println!(
            "{:<44} {:>6} {:>6} {:>9}",
            truncate(name, 44),
            a.table_files.len(),
            a.call_files.len(),
            a.sites
        );
    }
    println!();

    // ---- The question a ranking cannot answer on its own.
    println!("## What a shim set buys: entry points that never meet a missing API");
    println!(
        "An entry point is *covered* when every import it reaches within {MAX_DEPTH} calls is in\n\
         the set. Sets are the top N of the depth ranking, cumulatively, plus whatever\n\
         `--have` named. {} entry points in the denominator.",
        reached.len()
    );
    println!(
        "{:<34} {:>7} {:>10} {:>10} {:>10}",
        "shim set", "size", "covered", "%", "median gap"
    );
    let by_depth: Vec<&String> = {
        let mut v: Vec<(&String, &ImportAgg)> = agg.iter().collect();
        v.sort_by(|a, b| {
            b.1.reached_by_depth[MAX_DEPTH]
                .cmp(&a.1.reached_by_depth[MAX_DEPTH])
                .then(a.0.cmp(b.0))
        });
        v.into_iter().map(|(k, _)| k).collect()
    };
    let report_cover = |label: &str, have: &BTreeSet<u32>| {
        let mut covered = 0usize;
        let mut gaps: Vec<usize> = Vec::with_capacity(reached.len());
        for row in &reached {
            let missing = row.iter().filter(|k| !have.contains(k)).count();
            if missing == 0 {
                covered += 1;
            }
            gaps.push(missing);
        }
        gaps.sort_unstable();
        let median = gaps.get(gaps.len() / 2).copied().unwrap_or(0);
        println!(
            "{:<34} {:>7} {:>10} {:>9.1}% {:>10}",
            label,
            have.len(),
            covered,
            100.0 * covered as f64 / reached.len().max(1) as f64,
            median
        );
    };
    report_cover("nothing implemented", &BTreeSet::new());
    for n in [10usize, 20, 40, 80, 160, 320, 640] {
        let have: BTreeSet<u32> = by_depth
            .iter()
            .take(n)
            .filter_map(|k| intern.get(*k).copied())
            .collect();
        report_cover(&format!("top {n} by depth rank"), &have);
    }
    if !have_names.is_empty() {
        let have: BTreeSet<u32> = have_names
            .iter()
            .filter_map(|k| intern.get(k).copied())
            .collect();
        report_cover("--have (named on the command line)", &have);
        let unknown: Vec<&String> = have_names
            .iter()
            .filter(|k| !intern.contains_key(*k))
            .collect();
        if !unknown.is_empty() {
            println!(
                "  of the {} names given, {} are reached by no entry point in this sample: {:?}",
                have_names.len(),
                unknown.len(),
                unknown
            );
        }
    }
    println!();

    println!("## Imported by many, called by none — the gap the two rankings disagree about");
    println!(
        "`scan` is the credulous `FF 15`/`FF 25` byte count, `thunk` how many of those are the\n\
         `jmp [slot]` thunk shape, and `movreg` the `mov reg,[slot]` count. `scan == thunk` with\n\
         no anchored call site means the image builds the import's *address* and stores it\n\
         somewhere — a vtable slot, an exception-handler pointer — rather than calling it."
    );
    println!(
        "{:<44} {:>6} {:>9} {:>9} {:>9}",
        "function", "table", "scan", "thunk", "movreg"
    );
    rows.sort_by(|a, b| {
        b.1.table_files
            .len()
            .cmp(&a.1.table_files.len())
            .then(a.0.cmp(b.0))
    });
    let mut shown = 0;
    for (name, a) in rows.iter() {
        if !a.call_files.is_empty() || a.table_files.len() < 20 {
            continue;
        }
        println!(
            "{:<44} {:>6} {:>9} {:>9} {:>9}",
            truncate(name, 44),
            a.table_files.len(),
            a.scan_sites,
            a.thunk_positions,
            a.reg_load_sites
        );
        shown += 1;
        if shown >= 60 {
            break;
        }
    }
    println!();

    eprintln!("measured in {:.1}s", started.elapsed().as_secs_f64());
    Ok(ExitCode::SUCCESS)
}

fn truncate(s: &str, n: usize) -> String {
    if s.len() <= n {
        s.to_string()
    } else {
        format!("{}~", &s[..n - 1])
    }
}

fn run(args: &[String]) -> Result<ExitCode, String> {
    let root = repo_root();
    let entries = entries_from_args(args, &root)?;
    if entries.is_empty() {
        return Err("nothing to measure: the sample is empty".to_string());
    }

    // ---- The inputs, before anything is measured.
    let mut present = Vec::new();
    let mut skipped = Vec::new();
    let mut absent = Vec::new();
    for entry in entries {
        if entry.path.is_file() {
            present.push(entry);
        } else if entry.optional {
            skipped.push(entry);
        } else {
            absent.push(entry);
        }
    }
    if !absent.is_empty() {
        let mut message = format!(
            "{} of the sample's paths do not exist on this host:\n",
            absent.len()
        );
        for entry in &absent {
            message.push_str(&format!("  - {}\n", entry.path.display()));
        }
        message.push_str(
            "\nThis is a failure and not a skip on purpose. Measuring the rest would \
             print a percentage under a heading that names a sample it was not taken \
             over. Mark an entry `?` in the list if its absence is expected on some \
             hosts; it will then be reported as skipped by name.",
        );
        return Err(message);
    }

    println!("# remu64 instruction coverage");
    println!("binaries measured : {}", present.len());
    println!(
        "binaries skipped  : {} (marked optional, absent here)",
        skipped.len()
    );
    for entry in &skipped {
        println!("  skipped: {}", entry.raw);
    }
    println!();

    // ---- Phase A.
    let started = Instant::now();
    let mut scanned = Vec::new();
    for entry in &present {
        let one = scan(entry)?;
        eprintln!(
            "scanned {} ({}-bit): linear {} inst / {} undecodable, pdata {} funcs / {} inst",
            one.name,
            one.bitness,
            one.linear.total,
            one.linear.invalid,
            one.functions.len(),
            one.scoped.total
        );
        scanned.push(one);
    }

    let mut merged: BTreeMap<u32, Counts> = BTreeMap::new();
    let mut breadth: BTreeMap<u32, BTreeMap<Code, BTreeSet<usize>>> = BTreeMap::new();
    for (index, one) in scanned.iter().enumerate() {
        let base = one.base();
        merged.entry(one.bitness).or_default().merge(base);
        let per_bits = breadth.entry(one.bitness).or_default();
        for code in base.by_code.keys() {
            per_bits.entry(*code).or_default().insert(index);
        }
    }

    // ---- Phase B.
    let mut classes: BTreeMap<(u32, Code), Class> = BTreeMap::new();
    let mut anomalies: Vec<(u32, Code, Anomaly)> = Vec::new();
    for (bitness, counts) in &merged {
        eprintln!(
            "probing {} distinct encodings at {}-bit",
            counts.by_code.len(),
            bitness
        );
        for code in counts.by_code.keys() {
            match probe::probe(counts.sample[code].clone(), *bitness) {
                Ok(class) => {
                    classes.insert((*bitness, *code), class);
                }
                Err(anomaly) => anomalies.push((*bitness, *code, anomaly)),
            }
        }
    }

    // An encoding whose probe never came back has no class, and every number
    // below is computed over the encodings that do. Stopping here rather than
    // rolling up around the hole is the whole point: a percentage taken over
    // the encodings that happened to work is not the percentage it prints.
    if !anomalies.is_empty() {
        println!("\n## Anomalous probes — no coverage number was computed");
        for (bitness, code, anomaly) in &anomalies {
            println!("  {} {code:?} at {bitness}-bit", anomaly.tag());
        }
        return Err(format!(
            "{} encoding(s) were neither classified nor crashed loudly: a handler \
             panicked, or did not return. Every one of them would be missing from \
             the denominators, which is why this run stops instead of reporting \
             them.",
            anomalies.len()
        ));
    }

    // A missing verdict must never read as "not covered": that is a coverage
    // number quietly taken over fewer encodings than it claims. Every encoding
    // in `merged` was probed above, so a miss here is a bug in this driver, and
    // it says so rather than shrinking the numerator.
    let class_of = |bitness: u32, code: Code| -> Class {
        classes
            .get(&(bitness, code))
            .cloned()
            .unwrap_or_else(|| panic!("no verdict was recorded for {code:?} at {bitness}-bit"))
    };

    // ---- Phase C.
    let mut stats = Vec::new();
    for one in &scanned {
        let base = one.base();
        let mut counted = 0u64;
        let mut running = 0u64;
        for (code, n) in &base.by_code {
            if report::is_architectural_ud(*code) {
                continue;
            }
            counted += n;
            if class_of(one.bitness, *code).runs_without_halting() {
                running += n;
            }
        }
        let halts = |code: Code| {
            !report::is_architectural_ud(code)
                && !class_of(one.bitness, code).runs_without_halting()
        };
        stats.push(FileStat {
            name: one.name.clone(),
            bitness: one.bitness,
            linear_total: one.linear.total,
            linear_invalid: one.linear.invalid,
            scoped_total: one.scoped.total,
            functions: one.functions.len(),
            functions_halting: count_halting_functions(one, &halts)?,
            counted,
            running,
        });
    }

    // ---- Output.
    report::render_per_binary(&stats);
    for (bitness, counts) in &merged {
        let label = if *bitness == 64 {
            "64-bit (function-scoped where .pdata exists)"
        } else {
            "32-bit (linear sweep; these images have no .pdata)"
        };
        let empty = BTreeMap::new();
        let tally = report::tally(
            label,
            *bitness,
            counts,
            breadth.get(bitness).unwrap_or(&empty),
            &|code| class_of(*bitness, code),
            &stats,
        );
        report::render_tally(&tally);
    }
    eprintln!("\nmeasured in {:.1}s", started.elapsed().as_secs_f64());

    Ok(ExitCode::SUCCESS)
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args
        .iter()
        .any(|a| a == "-h" || a == "--help" || a == "help")
    {
        usage();
        return ExitCode::SUCCESS;
    }
    // `--` is what `cargo run -p remu64-coverage -- ...` leaves behind when the
    // caller passes one of their own; accept and drop it.
    let args: Vec<String> = args.into_iter().skip_while(|a| a == "--").collect();
    // `--imports` measures a different thing over the same sample: which
    // Windows APIs shipped code actually calls, and from how deep. It shares
    // the sample-list handling and nothing else.
    let imports_mode = args.iter().any(|a| a == "--imports");
    // `--peb` measures a third thing over the same sample: which TEB and PEB
    // fields shipped code dereferences, which is what sizes rdex's synthetic
    // PEB. See `peb.rs`.
    let peb_mode = args.iter().any(|a| a == "--peb");
    let args: Vec<String> = args
        .into_iter()
        .filter(|a| a != "--imports" && a != "--peb")
        .collect();
    let outcome = if imports_mode && peb_mode {
        Err("--imports and --peb measure different questions; run them one at a time".to_string())
    } else if imports_mode {
        run_imports(&args)
    } else if peb_mode {
        run_peb(&args)
    } else {
        run(&args)
    };
    match outcome {
        Ok(code) => code,
        Err(message) => {
            eprintln!("\ncoverage: {message}");
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base() -> PathBuf {
        PathBuf::from("D:/repo")
    }

    #[test]
    fn a_list_drops_comments_and_blank_lines() {
        let list = parse_list(
            "# the reference sample\n\
             \n\
             C:/Windows/System32/ntdll.dll\n\
             \n\
             # a trailing note\n",
            &base(),
        );
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].path, PathBuf::from("C:/Windows/System32/ntdll.dll"));
        assert!(!list[0].optional);
    }

    /// The `?` marker is the *only* way an entry may be absent without failing
    /// the run, so it has to be unambiguous and it has to survive the trim.
    #[test]
    fn a_question_mark_marks_an_entry_optional() {
        let list = parse_list("?target/release/rdex.exe\n? C:/x/y.dll\n", &base());
        assert_eq!(list.len(), 2);
        assert!(list[0].optional);
        assert!(list[1].optional);
        assert_eq!(list[0].path, base().join("target/release/rdex.exe"));
        assert_eq!(list[1].path, PathBuf::from("C:/x/y.dll"));
    }

    /// A relative entry names something inside the repository, so it must be
    /// resolved against the repository and not against whatever directory the
    /// command happened to be typed in.
    #[test]
    fn a_relative_entry_is_resolved_against_the_repository_root() {
        let list = parse_list("target/release/rdex.exe\n", &base());
        assert_eq!(list[0].path, base().join("target/release/rdex.exe"));
    }

    #[test]
    fn an_absolute_entry_is_left_alone() {
        let list = parse_list("C:/Windows/System32/ntdll.dll\n", &base());
        assert_eq!(list[0].path, PathBuf::from("C:/Windows/System32/ntdll.dll"));
    }

    /// A bare path on the command line is never optional: someone who typed it
    /// meant it, and silently measuring nothing would be worse than an error.
    #[test]
    fn a_path_given_on_the_command_line_is_mandatory() {
        let args = vec!["C:/nope.dll".to_string()];
        let entries = entries_from_args(&args, &base()).unwrap();
        assert_eq!(entries.len(), 1);
        assert!(!entries[0].optional);
    }

    /// The checked-in lists must parse, and every entry must be either absolute
    /// or resolvable inside the repository. A typo here is a run that fails on
    /// every host.
    #[test]
    fn the_checked_in_sample_lists_parse() {
        let root = repo_root();
        for list in DEFAULT_LISTS {
            let path = root.join("remu64-coverage").join(list);
            let text = std::fs::read_to_string(&path)
                .unwrap_or_else(|e| panic!("{} must be readable: {e}", path.display()));
            let entries = parse_list(&text, &root);
            assert!(!entries.is_empty(), "{list} must name at least one binary");
            for entry in &entries {
                assert!(
                    entry.path.is_absolute(),
                    "{}: every entry must resolve to an absolute path, got {}",
                    list,
                    entry.path.display()
                );
            }
        }
        // The plan's published figure was taken over 59 x64 binaries. If that
        // list is edited the figure has to be re-taken, so the count is pinned.
        let text =
            std::fs::read_to_string(root.join("remu64-coverage/samples/deep64.list")).unwrap();
        assert_eq!(parse_list(&text, &root).len(), 59);
        let text =
            std::fs::read_to_string(root.join("remu64-coverage/samples/deep32.list")).unwrap();
        assert_eq!(parse_list(&text, &root).len(), 43);
    }
}
