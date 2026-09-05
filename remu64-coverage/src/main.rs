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

mod pe;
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
        "usage: cargo xtask coverage [--] [PATH | @LISTFILE]...\n\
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
    match run(&args) {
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
