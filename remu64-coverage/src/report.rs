//! Tallies and the printed report.
//!
//! Everything that decides a printed *order* lives here, and every one of those
//! decisions is a total order over data that does not depend on iteration
//! order — see [`rank_missing`]. Task 4 of this plan re-runs the command after
//! new handlers land and diffs the two outputs; a line that moves because a
//! hash seed changed would make that diff worthless.

use std::collections::{BTreeMap, BTreeSet};

use iced_x86::{Code, Instruction, Mnemonic};

use crate::probe::Class;

/// The four classes in the order they are always printed, so two runs and two
/// readers see the same table shape even when a bucket is empty.
pub const CLASS_TAGS: [&str; 5] = [
    "Executes",
    "Executes(form-refused)",
    "RefusedByGuard",
    "NoArm",
    "DecoderRejects",
];

/// `UD0`/`UD1`/`UD2` are *architecturally* undefined: real silicon raises #UD on
/// them, so remu64 refusing them is correct behaviour and not a coverage gap.
/// Compilers emit `ud2` constantly — rustc for `unreachable`, MSVC after a
/// noreturn call — so leaving them in the denominator would move the headline by
/// more than most of the real gaps put together, in the wrong direction, for a
/// reason that has nothing to do with what remu64 implements.
pub fn is_architectural_ud(c: Code) -> bool {
    matches!(c.mnemonic(), Mnemonic::Ud0 | Mnemonic::Ud1 | Mnemonic::Ud2)
}

/// Static occurrences of every distinct encoding in one sweep, plus one real
/// sample of each encoding's bytes straight out of the binary.
///
/// The sample is the point: the probe runs *the bytes the compiler emitted*,
/// prefixes, displacement forms and all, rather than a canonical form this tool
/// re-encoded and could have got wrong.
#[derive(Default, Clone)]
pub struct Counts {
    pub by_code: BTreeMap<Code, u64>,
    pub sample: BTreeMap<Code, Vec<u8>>,
    /// Bytes iced could not decode. Data-in-code, mostly; reported per binary so
    /// a linear sweep's noise is visible rather than assumed.
    pub invalid: u64,
    /// Decoded instructions, before the UD* exclusion.
    pub total: u64,
}

impl Counts {
    pub fn feed(&mut self, inst: &Instruction, bytes: &[u8]) {
        if inst.is_invalid() {
            self.invalid += 1;
            return;
        }
        self.total += 1;
        *self.by_code.entry(inst.code()).or_insert(0) += 1;
        self.sample
            .entry(inst.code())
            .or_insert_with(|| bytes.to_vec());
    }

    pub fn merge(&mut self, other: &Counts) {
        for (k, v) in &other.by_code {
            *self.by_code.entry(*k).or_insert(0) += v;
        }
        for (k, v) in &other.sample {
            self.sample.entry(*k).or_insert_with(|| v.clone());
        }
        self.invalid += other.invalid;
        self.total += other.total;
    }
}

/// One binary's row in the per-binary table.
pub struct FileStat {
    pub name: String,
    pub bitness: u32,
    pub linear_total: u64,
    pub linear_invalid: u64,
    pub scoped_total: u64,
    pub functions: usize,
    pub functions_halting: usize,
    pub counted: u64,
    pub running: u64,
}

/// One line of the missing-encoding tail.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MissingRow {
    /// `Code`'s debug name — the tail is meant to be pasted into a grep.
    pub code: String,
    pub encoding: String,
    /// Static occurrences across the sample.
    pub count: u64,
    /// How many distinct binaries contain it.
    pub breadth: usize,
    pub tag: &'static str,
    /// The guard's feature list, or the CPUID features iced attributes to it.
    pub detail: String,
}

/// Rank the missing encodings by **breadth first**.
///
/// `docs/plans/production.md` records that ranking this tail by raw static count
/// was wrong three separate times: a count is dominated by whatever one
/// hand-written crypto kernel unrolls a thousand times, and implementing that
/// encoding unblocks exactly one binary. Breadth — how many distinct binaries
/// contain the encoding at all — is the number that predicts how many programs
/// stop halting when a handler lands, which is the only question this tail is
/// asked.
///
/// Count breaks a breadth tie and the `Code` name breaks a count tie, so the
/// order is total and two runs over the same corpus print the same tail.
pub fn rank_missing(rows: &mut [MissingRow]) {
    rows.sort_by(|a, b| {
        b.breadth
            .cmp(&a.breadth)
            .then(b.count.cmp(&a.count))
            .then(a.code.cmp(&b.code))
    });
}

/// `n / d` as a percentage, with an empty denominator reported as zero rather
/// than as `NaN`.
pub fn pct(n: u64, d: u64) -> f64 {
    if d == 0 {
        0.0
    } else {
        100.0 * n as f64 / d as f64
    }
}

/// Everything the aggregate section prints for one bitness.
pub struct Tally {
    pub label: &'static str,
    pub bitness: u32,
    pub binaries: usize,
    /// Instruction occurrences in the denominator (UD* excluded).
    pub instructions: u64,
    pub reach_arm: u64,
    pub running: u64,
    pub occurrences_by_class: BTreeMap<&'static str, u64>,
    pub distinct_by_class: BTreeMap<&'static str, usize>,
    pub distinct_codes: usize,
    pub distinct_running: usize,
    pub functions: u64,
    pub functions_halting: u64,
    /// How many binaries in this sample had no `.pdata`, so `main::Scanned::base`
    /// fell back to a linear sweep for them.
    ///
    /// A *per-binary* count on purpose. The aggregate `functions` is a sum, so a
    /// single `.pdata`-bearing image dropped into an otherwise 32-bit list would
    /// take it off zero and silence [`linear_sweep_caveat`] for the whole table —
    /// which is the failure that matters, a caveat printed too often being the
    /// harmless direction.
    pub binaries_linearly_swept: usize,
    pub binaries_with_no_halting_function: usize,
    pub missing: Vec<MissingRow>,
}

/// Build the aggregate from the merged counts and the per-encoding verdicts.
///
/// `class_of` must answer for every `Code` in `counts`; the driver probes every
/// encoding it saw and passes a lookup that panics on a miss, because a missing
/// verdict silently defaulted to "not covered" is a coverage number quietly
/// taken over fewer encodings than it claims.
pub fn tally(
    label: &'static str,
    bitness: u32,
    counts: &Counts,
    breadth: &BTreeMap<Code, BTreeSet<usize>>,
    class_of: &dyn Fn(Code) -> Class,
    stats: &[FileStat],
) -> Tally {
    let mut occurrences_by_class: BTreeMap<&'static str, u64> = BTreeMap::new();
    let mut distinct_by_class: BTreeMap<&'static str, usize> = BTreeMap::new();
    for tag in CLASS_TAGS {
        occurrences_by_class.insert(tag, 0);
        distinct_by_class.insert(tag, 0);
    }

    let mut instructions = 0u64;
    let mut reach_arm = 0u64;
    let mut running = 0u64;
    let mut distinct_codes = 0usize;
    let mut distinct_running = 0usize;
    let mut missing = Vec::new();

    for (code, n) in &counts.by_code {
        if is_architectural_ud(*code) {
            continue;
        }
        let class = class_of(*code);
        instructions += n;
        distinct_codes += 1;
        *occurrences_by_class.entry(class.tag()).or_insert(0) += n;
        *distinct_by_class.entry(class.tag()).or_insert(0) += 1;
        if class.reaches_arm() {
            reach_arm += n;
        }
        if class.runs_without_halting() {
            running += n;
            distinct_running += 1;
        } else {
            missing.push(MissingRow {
                code: format!("{code:?}"),
                encoding: format!("{:?}", code.op_code().encoding()),
                count: *n,
                breadth: breadth.get(code).map(BTreeSet::len).unwrap_or(0),
                tag: class.tag(),
                detail: detail_for(&class, &counts.sample[code], bitness),
            });
        }
    }
    rank_missing(&mut missing);

    let mine = stats.iter().filter(|s| s.bitness == bitness);
    let functions: u64 = mine.clone().map(|s| s.functions as u64).sum();
    let functions_halting: u64 = mine.clone().map(|s| s.functions_halting as u64).sum();
    // "At zero" means the binary has functions and none of them halt. A binary
    // with no `.pdata` has no functions to be clean, and counting it as clean
    // would inflate the figure with images the question was never asked of.
    let binaries_with_no_halting_function = mine
        .clone()
        .filter(|s| s.functions > 0 && s.functions_halting == 0)
        .count();
    let binaries_linearly_swept = mine.clone().filter(|s| s.functions == 0).count();

    Tally {
        label,
        bitness,
        binaries: mine.count(),
        instructions,
        reach_arm,
        running,
        occurrences_by_class,
        distinct_by_class,
        distinct_codes,
        distinct_running,
        functions,
        functions_halting,
        binaries_linearly_swept,
        binaries_with_no_halting_function,
        missing,
    }
}

/// What to print in the tail's last column: the guard's own feature list where
/// there is one, and otherwise the CPUID features iced attributes to the
/// encoding — which is what tells a reader whether a `NoArm` line is a family
/// remu64 means to implement or one it has never claimed.
fn detail_for(class: &Class, sample: &[u8], bitness: u32) -> String {
    if let Class::RefusedByGuard(why) = class {
        return why.clone();
    }
    if let Class::Executes {
        refused_form: Some(why),
    } = class
    {
        return why.clone();
    }
    let mut decoder =
        iced_x86::Decoder::with_ip(bitness, sample, 0x1000, iced_x86::DecoderOptions::NONE);
    let inst = decoder.decode();
    inst.cpuid_features()
        .iter()
        .map(|f| format!("{f:?}"))
        .collect::<Vec<_>>()
        .join(",")
}

/// The per-binary table.
pub fn render_per_binary(stats: &[FileStat]) {
    println!("## Per-binary");
    println!(
        "{:<34} {:>4} {:>11} {:>9} {:>11} {:>8} {:>8} {:>9}",
        "binary", "bits", "linear", "invalid", "scoped", "funcs", "halt-fn", "run%"
    );
    for s in stats {
        println!(
            "{:<34} {:>4} {:>11} {:>9} {:>11} {:>8} {:>8} {:>8.3}%",
            s.name,
            s.bitness,
            s.linear_total,
            s.linear_invalid,
            s.scoped_total,
            s.functions,
            s.functions_halting,
            pct(s.running, s.counted)
        );
    }
}

/// One aggregate section: the four-way classification, then the headline rates
/// with their numerators and denominators in the open, then the tail.
/// The discount a reader must apply to a tail taken from a linear sweep, or
/// `None` when the sample was function-scoped and no discount applies.
///
/// This sits beside the ranked tail rather than in a document because the tail
/// is where work gets prioritised, and the tail of a linearly-swept sample is
/// almost entirely data. X3 measured it: against a baseline of **23.33%** of all
/// linearly-swept 32-bit instructions being anchored instruction starts —
/// recursive descent from the export directory and the entry point — only
/// **0.73%** of the sites in this table's 32-bit rows are (390 of 53,642). The
/// gap is 32x. `BOUND` at 24,210 sites in 41 of 43 binaries topped this table
/// for six waves and is a switch jump table read as code; `HLT` in 40 of 43
/// user-mode DLLs was never possible.
///
/// Keyed on how many *binaries* had no `.pdata` — so `main::Scanned::base` fell
/// back to the linear sweep for them — rather than on the bitness, because the
/// property that makes the tail noisy is the sweep and not the width.
///
/// **Per binary, because that is the direction that fails safe.** The obvious
/// predicate is the aggregate `t.functions == 0`. It is correct for a list that
/// is wholly one way or wholly the other, and wrong for a mixed one in the way
/// that costs: `functions` is a sum over the sample, so a single
/// `.pdata`-bearing image appearing in a 32-bit list takes it off zero and
/// removes the warning from the *entire* table rather than weakening it.
/// Counting binaries means a mixed sample still warns, and says what fraction of
/// itself the warning is about.
///
/// See `main`'s "How much noise, measured" and
/// `docs/research/2026-09-02-real-binary-coverage.md` §3.3a.
fn linear_sweep_caveat(t: &Tally) -> Option<String> {
    if t.binaries_linearly_swept == 0 {
        return None;
    }
    let scope = if t.binaries_linearly_swept == t.binaries {
        "this sample has no .pdata and was swept linearly, so this table is".to_string()
    } else {
        format!(
            "{} of this sample's {} binaries have no .pdata and were swept linearly,\n\
             \x20 so part of this table is",
            t.binaries_linearly_swept, t.binaries
        )
    };
    Some(format!(
        "  NOTE: {scope}\n\
         \x20 dominated by data-in-code. Measured (X3): 23.3% of all instructions in a\n\
         \x20 linear 32-bit sweep are also starts under an export-anchored decode, but\n\
         \x20 only 0.7% of the sites below are. Read every count here as an upper bound\n\
         \x20 of roughly 32x, and confirm a row against an anchored sweep before sizing\n\
         \x20 work by it.\n"
    ))
}

pub fn render_tally(t: &Tally) {
    println!("\n## Aggregate — {}", t.label);
    println!("bitness                        : {}", t.bitness);
    println!("binaries                       : {}", t.binaries);
    println!(
        "instructions counted           : {} (UD0/UD1/UD2 excluded: architecturally #UD)",
        t.instructions
    );

    println!("\n### Four-way classification");
    println!(
        "{:<24} {:>13} {:>10} {:>10} {:>9}",
        "class", "instructions", "share", "encodings", "share"
    );
    for tag in CLASS_TAGS {
        let occ = t.occurrences_by_class.get(tag).copied().unwrap_or(0);
        let dis = t.distinct_by_class.get(tag).copied().unwrap_or(0);
        println!(
            "{:<24} {:>13} {:>9.4}% {:>10} {:>8.4}%",
            tag,
            occ,
            pct(occ, t.instructions),
            dis,
            pct(dis as u64, t.distinct_codes as u64)
        );
    }

    println!("\n### Headline");
    println!(
        "reach a dispatch arm           : {} / {}  ({:.4}%)",
        t.reach_arm,
        t.instructions,
        pct(t.reach_arm, t.instructions)
    );
    println!(
        "execute without halting        : {} / {}  ({:.4}%)",
        t.running,
        t.instructions,
        pct(t.running, t.instructions)
    );
    println!(
        "distinct encodings executing   : {} / {}  ({:.4}%)",
        t.distinct_running,
        t.distinct_codes,
        pct(t.distinct_running as u64, t.distinct_codes as u64)
    );
    // Without `.pdata` there are no function boundaries, so there is no
    // function-level question to answer. Printing `0 / 0 (0.0000%)` would read
    // as a perfect score for a measurement that was never taken.
    if t.functions == 0 {
        println!("functions containing a halt    : n/a (no .pdata in this sample)");
        println!("binaries with no such function : n/a (no .pdata in this sample)");
    } else {
        println!(
            "functions containing a halt    : {} / {}  ({:.4}%)",
            t.functions_halting,
            t.functions,
            pct(t.functions_halting, t.functions)
        );
        println!(
            "binaries with no such function : {} / {}",
            t.binaries_with_no_halting_function, t.binaries
        );
    }

    println!("\n### Encodings that halt the guest, ranked by breadth");
    if let Some(caveat) = linear_sweep_caveat(t) {
        print!("{caveat}");
    }
    println!(
        "{:>6} {:>10} {:>8} {:<38} {:<9} {:<22} detail",
        "files", "count", "ppm", "Code", "encoding", "class"
    );
    if t.missing.is_empty() {
        println!("  (none: every encoding in this sample runs)");
    }
    for row in &t.missing {
        println!(
            "{:>6} {:>10} {:>8.1} {:<38} {:<9} {:<22} {}",
            row.breadth,
            row.count,
            1e6 * row.count as f64 / t.instructions.max(1) as f64,
            row.code,
            row.encoding,
            row.tag,
            row.detail
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(code: &str, count: u64, breadth: usize) -> MissingRow {
        MissingRow {
            code: code.to_string(),
            encoding: "Legacy".to_string(),
            count,
            breadth,
            tag: "NoArm",
            detail: String::new(),
        }
    }

    fn empty_tally(functions: u64) -> Tally {
        sample_tally(1, if functions == 0 { 1 } else { 0 }, functions)
    }

    /// `binaries` images, `linear` of which had no `.pdata`.
    fn sample_tally(binaries: usize, linear: usize, functions: u64) -> Tally {
        Tally {
            label: "test",
            bitness: 32,
            binaries,
            instructions: 0,
            reach_arm: 0,
            running: 0,
            occurrences_by_class: BTreeMap::new(),
            distinct_by_class: BTreeMap::new(),
            distinct_codes: 0,
            distinct_running: 0,
            functions,
            functions_halting: 0,
            binaries_linearly_swept: linear,
            binaries_with_no_halting_function: 0,
            missing: Vec::new(),
        }
    }

    /// The tail of a linearly-swept sample is 32x over-counted (X3), and the
    /// place a reader meets that fact has to be the table itself. Pinned in both
    /// directions: a function-scoped sample must *not* carry the caveat, because
    /// a warning printed on every sample is a warning nobody reads.
    #[test]
    fn a_linear_sample_carries_its_discount_and_a_scoped_one_does_not() {
        let caveat = linear_sweep_caveat(&empty_tally(0)).expect("a linear sample is discounted");
        assert!(caveat.contains("23.3%"), "the baseline must be quoted");
        assert!(
            caveat.contains("0.7%"),
            "the measured tail rate must be quoted"
        );
        assert!(linear_sweep_caveat(&empty_tally(1)).is_none());
    }

    /// The fail-safe direction, and the reason the predicate counts binaries
    /// rather than reading the aggregate `functions`.
    ///
    /// A 43-binary list where one image happens to carry `.pdata` sums to
    /// `functions > 0`, which under the old predicate silenced the caveat for
    /// the *whole* table — 42 linearly-swept binaries' worth of data-in-code
    /// presented with no warning at all. It must still warn, and it must say how
    /// much of the sample it is warning about.
    #[test]
    fn a_mixed_sample_still_warns_and_says_how_much_of_it_is_linear() {
        let mixed = sample_tally(43, 42, 900);
        let caveat = linear_sweep_caveat(&mixed).expect("a mixed sample must still warn");
        assert!(
            caveat.contains("42 of this sample's 43 binaries"),
            "the caveat must scope itself; got:\n{caveat}"
        );
        assert!(
            caveat.contains("23.3%"),
            "the baseline must survive scoping"
        );

        // And the other direction stays silent: every binary function-scoped.
        assert!(linear_sweep_caveat(&sample_tally(43, 0, 900)).is_none());
    }

    /// The finding this ranking exists for: 20,000 occurrences inside a single
    /// binary is a narrower risk than 200 spread over forty, and a tail sorted
    /// by count puts the narrow one first.
    #[test]
    fn breadth_outranks_raw_count() {
        let mut rows = vec![row("Wide", 200, 40), row("Narrow", 20_000, 1)];
        rank_missing(&mut rows);
        assert_eq!(
            rows.iter().map(|r| r.code.as_str()).collect::<Vec<_>>(),
            vec!["Wide", "Narrow"]
        );
    }

    #[test]
    fn count_breaks_a_breadth_tie_and_the_name_breaks_a_count_tie() {
        let mut rows = vec![
            row("Bbb", 5, 3),
            row("Aaa", 5, 3),
            row("Ccc", 9, 3),
            row("Ddd", 1, 4),
        ];
        rank_missing(&mut rows);
        assert_eq!(
            rows.iter().map(|r| r.code.as_str()).collect::<Vec<_>>(),
            vec!["Ddd", "Ccc", "Aaa", "Bbb"]
        );
    }

    /// Determinism is the requirement, not a nicety: task 4 diffs two runs of
    /// this command. The order must not depend on the order rows arrived in.
    #[test]
    fn the_order_does_not_depend_on_the_input_order() {
        let mut a = vec![row("Aaa", 5, 3), row("Bbb", 5, 3), row("Ccc", 5, 3)];
        let mut b = vec![row("Ccc", 5, 3), row("Bbb", 5, 3), row("Aaa", 5, 3)];
        rank_missing(&mut a);
        rank_missing(&mut b);
        assert_eq!(a, b);
    }

    #[test]
    fn ud_is_excluded_from_the_coverage_question() {
        assert!(is_architectural_ud(Code::Ud2));
        assert!(is_architectural_ud(Code::Ud1_r32_rm32));
        assert!(!is_architectural_ud(Code::Nopd));
        assert!(!is_architectural_ud(Code::Add_rm32_r32));
    }

    #[test]
    fn an_empty_denominator_is_zero_and_not_nan() {
        assert_eq!(pct(0, 0), 0.0);
        assert_eq!(pct(1, 4), 25.0);
    }
}
