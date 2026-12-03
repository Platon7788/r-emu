//! The production-only x86 work bounds' headroom on dumps (task X86-TAILS,
//! after X86-BOUNDS-M2's LOW-2: its equality sets hold PE files only).
//!
//! Every 32-bit module of every folder of the local dump-folder corpus that
//! opens is read through the doors a consumer uses: `DumpFolder::load`,
//! `into_snapshot`, `memory_in(TebWidth::Bits32, OriginSet::IMAGE)` and
//! `FunctionMap::of_mapped_memory_with` with x86 discovery on and its trace
//! kept. For each production-only bound the trace's row gives `used` and
//! `limit`; the worst `used / limit` over the corpus must stay at or under
//! one half (M2's margin rule). Every row of the trace that refused work, on
//! every module, must be a line of the local record [`CUTS_RECORD`], exactly.
//!
//! Off-line: the sweep builds a few thousand maps, so it is `#[ignore]`d and
//! run by hand in release:
//! `cargo test --release -p rdex --test x86_dump_headroom -- --ignored --nocapture`.
//! Without the corpus it skips, and under `RDEX_REQUIRE_DUMP_FOLDER_CORPUS=1`
//! it fails naming the variable (`dump_folder_local`).
//!
//! **Red when it was written** (task X86-TAILS, 2026-11-03, 2,574 modules
//! of 21 folders, release build): `instruction_visits` and
//! `relation_visits` were cut on real modules, `proposals` reached 0.88 and
//! `relation_entries` 0.53, and 72 module instances carried a `PE0370`
//! ceiling. The modules measured for it hold all of their code pages, the
//! same limits and cuts held before task X86-BOUNDS-M2, and the binding
//! limit was each bound's share of the decode budget, calibrated on the
//! development rows only. Task X86-DUMP-BOUNDS re-derived the shares from
//! this corpus with every work limit lifted (`limits.rs`, at each `k`; the
//! SCC allowance was not lifted, which matters for one module, see below).
//!
//! **What the half means.** That first reading at or under one half follows
//! from the calibration: the limits were set to at least twice the largest
//! figure of this same corpus. It is no evidence that those limits are safe,
//! and from then on the test is a regression ratchet: it goes red when work
//! grows, a limit falls, a new input needs more, or a cut changes. Safety in
//! CPU and memory is measured elsewhere (the fuzz oracle, process peaks).
//!
//! **The record is read before the sweep.** A missing record, or a line no
//! sweep could write, is red at once. A line that only disagrees with what
//! a module measures can be told only once that module is measured, so it is
//! red when the sweep ends, with every difference listed for one re-pin.
//!
//! **The cuts that remain** (2026-11-06, 2,882 modules of 23 folders), each
//! pinned by instance in the record, none of them a production-only bound:
//! - `scc_work`, 19 instances of one large driver module: containment
//!   selection's `32 * (V + E + 1)` allowance runs out after a few rounds, and
//!   discovery stops there, `NotJudged` and named. This map is badly
//!   incomplete: it holds about half the module's functions, an estimate,
//!   since ground truth is not available. The estimate comes from byte
//!   proxies, and a build with the allowance lifted and every work limit
//!   raised 64 times, itself still cut on relation visits, found starts of the
//!   same shape as the kept ones, at about 80 times the time on a loaded host.
//!   The limit stays all the same, because the allowance is not what is
//!   short. Lifted alone, the build cuts on relation visits one round later
//!   for under 1% more functions. Lifted with them, the headroom rule asks
//!   for a relation cap over a hundred times this one, hours for one map, and
//!   multiplies the allowance a hostile input may spend. The cost is the
//!   components graph's queries per round, and that is the lever, not this
//!   limit.
//! - `walk_bytes`, 29 instances of packed modules: a walk reached
//!   `limits::MAX_FUNCTION_DECODE_BYTES`, 1 MiB, the frozen laboratory's
//!   constant, and the same cuts held before task X86-BOUNDS-M2. Of the 86
//!   such walks of the first 23 instances, 74 ran over 99% through bytes the
//!   image does not back (`add [eax],al` over zero fill); the other 12 ran a
//!   whole MiB through present code without a stop.
//! - `jump_entries_per_table`, 51 instances of three modules: a table reached
//!   the library's fixed 1,024 entries (named by `X86_JUMP_TABLE_CEILING`).
//!   Pinned by the count and starts of the cut tables, not re-derived. The
//!   cut costs more than the entries past 1,024, because it also stops the
//!   owner's walk: on one instance of each module (2026-11-06, scratch
//!   builds), a walk that went on past the cut gave 0.2% to 11% more functions,
//!   and reading the tables whole gave next to nothing beyond that. In 43 of
//!   those 67 cut tables the 1,024 entries read run into another dispatch's
//!   slots, and in 11 more the run of pointers does so later, past what was
//!   read, so those 11 may be one real switch up to the cut.

#[path = "dump_folder_local/mod.rs"]
mod dump_folder_local;

use std::collections::{BTreeMap, BTreeSet};

use rdex::DiskImageOptions;
use rdex::cancel::ReadOptions;
use rdex::dump_folder::DumpFolder;
use rdex::function_map::{DiscoveryBound, FunctionMap, FunctionMapOptions, X86DiscoveryTrace};
use rdex::origin::OriginSet;
use rdex::teb_worlds::TebWidth;

/// The bounds `x86_relative_limit` makes over the work basis, the rows M2's
/// headroom table judged (the shared decode budget and the library's fixed
/// caps are rows too, printed but not held here).
const PRODUCTION_ONLY: &[&str] = &[
    "instruction_visits",
    "relation_visits",
    "relation_entries",
    "proposals",
    "dispatch_slot_reads",
    "dispatch_lookahead_reads",
    "unbacked_decode_entries",
    "unbacked_decode_pages",
];

/// M2's margin rule: every production-only bound keeps at least half its
/// limit on a real input.
const MARGIN: f64 = 0.5;

/// Fewer modules measured than this is a sweep that did not run in full:
/// the corpus gave 2,574 on 2026-11-03, 2,882 with two more folders on
/// 2026-11-06.
const MODULE_FLOOR: usize = 2_800;

/// The most modules that may fail to read as a PE: 12 on 2026-11-06 (two
/// per folder in six folders, whose section tables run past their
/// `SizeOfImage`).
const UNREAD_CAP: usize = 12;

/// The record of every ceiling a real module reaches, in the records
/// directory beside `taxonomy.tsv`, outside git like them: one line per
/// module instance and ceiling, `<folder>\t<module>\t<base>\t<ceiling>`, as
/// [`pin_line`] writes it. The sweep's cuts must be its lines exactly: a
/// changed figure, a new instance and a line no module matches are all red.
const CUTS_RECORD: &str = "x86_headroom_cuts.tsv";

/// The worst `used / limit` of one row and where.
#[derive(Debug, Clone, Default)]
struct Worst {
    ratio: f64,
    used: u64,
    limit: u64,
    bound: bool,
    at: String,
}

/// The most starts the trace keeps of one kind of cut.
const TRACED_STARTS: usize = 64;

/// A cut kept by count and starts, not by its row's figures, which are the
/// same for any number of cuts.
fn counted(name: &str, label: &str, count: usize, starts: &[u32]) -> String {
    let starts: Vec<_> = starts.iter().map(|at| format!("{at:#x}")).collect();
    format!("{name} {label}={count} starts={}", starts.join(","))
}

/// Every ceiling that refused work in this build, from the trace's structured
/// rows and never from `PE0370`'s text: that text's `ceilings:` list does not
/// name the SCC allowance or a jump table's. A walk cut and a jump-table cut
/// give their count and starts, any other cut its figures. A failed invariant
/// check is the row `invariant_checks`, used 1 of 0.
fn module_cuts(trace: &X86DiscoveryTrace) -> Vec<String> {
    trace
        .bounds
        .iter()
        .filter(|(_, row)| row.bound)
        .map(|(&name, row)| match name {
            "walk_bytes" => counted(name, "walks", trace.long_walks, &trace.long_walk_starts),
            "jump_entries_per_table" => counted(
                name,
                "tables",
                trace.jump_table_cuts,
                &trace.jump_table_cut_starts,
            ),
            _ => format!("{name} {}/{}", row.used, row.limit),
        })
        .collect()
}

/// One line of [`CUTS_RECORD`].
fn pin_line(folder: &str, module: &str, base: u64, cut: &str) -> String {
    format!("{folder}\t{module}\t{base:#x}\t{cut}")
}

/// The lines of a [`CUTS_RECORD`] text.
fn pinned(text: &str) -> BTreeSet<String> {
    text.lines()
        .map(str::trim_end)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(str::to_string)
        .collect()
}

/// Why `line` of the record cannot be a line of this sweep, whatever it
/// measures: not [`pin_line`]'s shape, a folder that does not open, a count
/// its starts do not fit, or a kept-by-count cut in the figures form, the
/// form that pinned nothing but a constant.
fn stale_line(line: &str, folders: &BTreeSet<&str>) -> Option<String> {
    let fields: Vec<_> = line.split('\t').collect();
    let &[folder, _, base, cut] = fields.as_slice() else {
        return Some(format!("not four fields: {line}"));
    };
    if !folders.contains(folder) {
        return Some(format!("a folder that does not open: {line}"));
    }
    if !base.starts_with("0x") {
        return Some(format!("no base: {line}"));
    }
    let Some((name, figures)) = cut.split_once(' ') else {
        return Some(format!("no figures: {line}"));
    };
    let label = match name {
        "walk_bytes" => "walks=",
        "jump_entries_per_table" => "tables=",
        _ => {
            let whole = figures.split_once('/').is_some_and(|(used, limit)| {
                used.parse::<u64>().is_ok() && limit.parse::<u64>().is_ok()
            });
            return (!whole).then(|| format!("no used/limit: {line}"));
        }
    };
    let fits = figures
        .strip_prefix(label)
        .and_then(|rest| rest.split_once(" starts="))
        .and_then(|(count, starts)| Some((count.parse::<usize>().ok()?, starts)))
        .is_some_and(|(count, starts)| {
            starts.split(',').filter(|at| at.starts_with("0x")).count() == count.min(TRACED_STARTS)
        });
    (!fits).then(|| format!("no count and starts: {line}"))
}

/// What keeps a sweep's cuts from being the record's, each with what it is.
fn pin_differences(measured: &BTreeSet<String>, record: &BTreeSet<String>) -> Vec<String> {
    let new = measured
        .difference(record)
        .map(|l| format!("not pinned: {l}"));
    let gone = record
        .difference(measured)
        .map(|l| format!("pinned, not measured: {l}"));
    new.chain(gone).collect()
}

fn bound(used: u64, limit: u64, cut: bool) -> DiscoveryBound {
    let mut row = DiscoveryBound::default();
    row.used = used;
    row.limit = limit;
    row.bound = cut;
    row
}

/// A cut that `PE0370`'s `ceilings:` list leaves quiet is still a cut: this
/// is what that summary says of a real module, up to the semicolon a parser
/// of the text stopped at, while its work note holds `SCC work=..., cut=true`.
/// Review finding MEDIUM 1.
#[test]
fn an_scc_cut_behind_a_quiet_ceilings_list_is_a_cut() {
    let mut trace = X86DiscoveryTrace::default();
    trace.bounds.insert("relation_visits", bound(10, 20, false));
    assert!(module_cuts(&trace).is_empty());
    trace.bounds.insert("scc_work", bound(640, 640, true));
    assert_eq!(module_cuts(&trace), ["scc_work 640/640"]);
}

/// A failed invariant check sets no ceiling's flag, so only its own row
/// carries it (the x86 lib test holds that the row is set at every site):
/// re-review finding MEDIUM 2 (a).
#[test]
fn a_failed_invariant_check_is_a_cut() {
    let mut trace = X86DiscoveryTrace::default();
    trace.bounds.insert("invariant_checks", bound(0, 0, false));
    assert!(module_cuts(&trace).is_empty());
    trace.bounds.insert("invariant_checks", bound(1, 0, true));
    assert_eq!(module_cuts(&trace), ["invariant_checks 1/0"]);
}

/// The row of a jump-table cut reads the same for any number of tables, so
/// the line holds their count and starts: 9 tables becoming 40 is red.
/// Re-review finding MEDIUM 2 (b).
#[test]
fn nine_cut_tables_becoming_forty_differs_from_the_record() {
    let mut trace = X86DiscoveryTrace::default();
    trace
        .bounds
        .insert("jump_entries_per_table", bound(1024, 1024, true));
    let tables = |count: u32| (0..count).map(|n| 0x1000 * (n + 1)).collect::<Vec<u32>>();
    trace.jump_table_cuts = 9;
    trace.jump_table_cut_starts = tables(9);
    let nine: BTreeSet<_> = module_cuts(&trace).into_iter().collect();
    assert!(pin_differences(&nine, &nine).is_empty());
    trace.jump_table_cuts = 40;
    trace.jump_table_cut_starts = tables(40);
    let forty: BTreeSet<_> = module_cuts(&trace).into_iter().collect();
    assert_eq!(pin_differences(&forty, &nine).len(), 2);
    // Past what the trace keeps, the count alone still differs.
    trace.jump_table_cuts = 70;
    trace.jump_table_cut_starts = tables(64);
    let seventy: BTreeSet<_> = module_cuts(&trace).into_iter().collect();
    trace.jump_table_cuts = 71;
    let more: BTreeSet<_> = module_cuts(&trace).into_iter().collect();
    assert_eq!(pin_differences(&more, &seventy).len(), 2);
}

/// What the sweep refuses before it measures anything: the figures form of a
/// table cut, a folder that no longer opens, and a count its starts do not
/// fit. Every line this test writes passes. Re-review finding LOW 7.
#[test]
fn a_stale_record_line_is_refused_before_the_sweep() {
    let folders: BTreeSet<&str> = ["F"].into();
    let table = |cut: &str| pin_line("F", "M.dll", 0x1000, cut);
    for good in [
        table("jump_entries_per_table tables=2 starts=0x10,0x20"),
        table("walk_bytes walks=1 starts=0x10"),
        table("scc_work 640/640"),
    ] {
        assert_eq!(stale_line(&good, &folders), None);
    }
    let many: Vec<_> = (1..=64).map(|n| format!("{n:#x}")).collect();
    let past = format!("walk_bytes walks=70 starts={}", many.join(","));
    assert_eq!(stale_line(&table(&past), &folders), None);
    for bad in [
        table("jump_entries_per_table 1024/1024"),
        table("jump_entries_per_table tables=3 starts=0x10,0x20"),
        table("walk_bytes walks=2 starts=0x10"),
        table("scc_work"),
        table("scc_work many"),
        pin_line("G", "M.dll", 0x1000, "scc_work 640/640"),
        "F\tM.dll\tscc_work 640/640".to_string(),
    ] {
        assert!(stale_line(&bad, &folders).is_some(), "{bad}");
    }
}

#[test]
fn every_row_that_refused_work_is_a_cut_and_a_walk_gives_its_starts() {
    let mut trace = X86DiscoveryTrace::default();
    trace
        .bounds
        .insert("jump_entries_per_table", bound(1024, 1024, true));
    trace
        .bounds
        .insert("walk_bytes", bound(1_048_563, 1_048_576, true));
    trace.jump_table_cuts = 1;
    trace.jump_table_cut_starts = vec![0x3000];
    trace.long_walks = 2;
    trace.long_walk_starts = vec![0x1000, 0x2000];
    assert_eq!(
        module_cuts(&trace),
        [
            "jump_entries_per_table tables=1 starts=0x3000",
            "walk_bytes walks=2 starts=0x1000,0x2000"
        ]
    );
}

/// The pin is exact, instance by instance: review finding MEDIUM 2's
/// `walk=6` becoming `walk=7`, a new instance, and one that went away.
#[test]
fn a_changed_new_or_missing_cut_differs_from_the_record() {
    let six = pin_line("F", "M.dll", 0x2000_0000, "walk_bytes walks=6 starts=0x1");
    let seven = pin_line("F", "M.dll", 0x2000_0000, "walk_bytes walks=7 starts=0x1");
    let other = pin_line("G", "M.dll", 0x2000_0000, "walk_bytes walks=6 starts=0x1");
    let record = pinned(&format!("# comment\n{six}\n\n"));
    let same: BTreeSet<_> = [six.clone()].into();
    assert_eq!(record, same);
    assert!(pin_differences(&same, &record).is_empty());
    let changed = pin_differences(&[seven.clone()].into(), &record);
    assert_eq!(
        changed,
        [
            format!("not pinned: {seven}"),
            format!("pinned, not measured: {six}")
        ]
    );
    let more = pin_differences(&[six.clone(), other.clone()].into(), &record);
    assert_eq!(more, [format!("not pinned: {other}")]);
    let none = pin_differences(&BTreeSet::new(), &record);
    assert_eq!(none, [format!("pinned, not measured: {six}")]);
}

#[test]
#[ignore = "off-line: builds the map of every 32-bit module of the local dump corpus; run by hand in release"]
fn every_32_bit_dump_module_keeps_half_of_every_x86_work_bound() {
    let required = std::env::var("RDEX_REQUIRE_DUMP_FOLDER_CORPUS").as_deref() == Ok("1");
    let Some(local) = dump_folder_local::local(required, "the x86 work bounds' headroom on dumps")
    else {
        return;
    };
    // Before the sweep: an hour's measurement must not end on a record that
    // was never there, or that no sweep could equal.
    let path = local.record(CUTS_RECORD);
    let record = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("{}: {e}: the record of argued cuts", path.display()));
    let record = pinned(&record);
    let opens: BTreeSet<&str> = local.opens().into_iter().collect();
    let stale: Vec<_> = record
        .iter()
        .filter_map(|line| stale_line(line, &opens))
        .collect();
    assert!(
        stale.is_empty(),
        "{} stale line(s) in {}:\n{}",
        stale.len(),
        path.display(),
        stale.join("\n")
    );
    let options = FunctionMapOptions::new().with_x86_discovery_trace();
    let mut worst: BTreeMap<&'static str, Worst> = BTreeMap::new();
    let mut cuts = BTreeSet::new();
    let mut unread = Vec::new();
    let mut empty = Vec::new();
    let (mut measured, mut untraced) = (0usize, 0usize);
    for folder in local.opens() {
        let snapshot = DumpFolder::load(&local.root.join(folder), &ReadOptions::new())
            .unwrap_or_else(|e| panic!("{folder}: {e}"))
            .into_snapshot(&DiskImageOptions::searching().nt_symbol_path(false))
            .unwrap_or_else(|e| panic!("{folder}: {e}"));
        let memory = snapshot.memory_in(TebWidth::Bits32, OriginSet::IMAGE);
        let mut modules = 0;
        for module in snapshot.modules_in(TebWidth::Bits32) {
            let at = format!("{folder}\\{} at {:#x}", module.name, module.base);
            let map = match FunctionMap::of_mapped_memory_with(&memory, module.base, None, &options)
            {
                Ok(map) => map,
                Err(e) => {
                    unread.push(format!("{at}: {e:#}"));
                    continue;
                }
            };
            if map.is_64_bit() {
                continue;
            }
            let Some(trace) = map.x86_discovery_trace() else {
                untraced += 1;
                continue;
            };
            measured += 1;
            modules += 1;
            for cut in module_cuts(trace) {
                cuts.insert(pin_line(folder, &module.name, module.base, &cut));
            }
            if let Some(scc) = trace.bounds.get("scc_work")
                && !scc.bound
                && scc.used as f64 > scc.limit as f64 * MARGIN
            {
                eprintln!(
                    "past half the SCC allowance: {at}: {}/{}",
                    scc.used, scc.limit
                );
            }
            for (&name, row) in &trace.bounds {
                // Work against a zero allowance is past any margin.
                let ratio = if row.limit == 0 {
                    if row.used == 0 { 0.0 } else { f64::INFINITY }
                } else {
                    row.used as f64 / row.limit as f64
                };
                let w = worst.entry(name).or_default();
                if ratio > w.ratio || (w.at.is_empty() && row.limit != 0) {
                    *w = Worst {
                        ratio,
                        used: row.used,
                        limit: row.limit,
                        bound: row.bound,
                        at: at.clone(),
                    };
                }
            }
        }
        eprintln!("{folder}: {modules} 32-bit module(s) measured");
        if modules == 0 && snapshot.modules_in(TebWidth::Bits32).next().is_some() {
            empty.push(folder);
        }
    }
    eprintln!(
        "{measured} module(s) measured, {untraced} without a trace, {} unread",
        unread.len()
    );
    for line in &unread {
        eprintln!("unread: {line}");
    }
    eprintln!("| bound | held | worst used/limit | used | limit | cut | where |");
    eprintln!("|---|---|---|---|---|---|---|");
    for (name, w) in &worst {
        eprintln!(
            "| {name} | {} | {:.4} | {} | {} | {} | {} |",
            if PRODUCTION_ONLY.contains(name) {
                "yes"
            } else {
                "no"
            },
            w.ratio,
            w.used,
            w.limit,
            w.bound,
            w.at
        );
    }
    for cut in &cuts {
        eprintln!("CUT\t{cut}");
    }
    let differences = pin_differences(&cuts, &record);
    assert!(
        differences.is_empty(),
        "{} difference(s) between the cuts on real dump modules and {CUTS_RECORD}:\n{}",
        differences.len(),
        differences.join("\n")
    );
    assert_eq!(
        untraced, 0,
        "a module without a trace is a module whose cuts were not read"
    );
    assert!(
        measured >= MODULE_FLOOR,
        "{measured} 32-bit modules measured, under the floor of {MODULE_FLOOR}: the sweep did not run in full"
    );
    assert!(
        empty.is_empty(),
        "folders listing 32-bit modules of which none was measured: {empty:?}"
    );
    assert!(
        unread.len() <= UNREAD_CAP,
        "{} modules could not be read as a PE, above the cap of {UNREAD_CAP}:\n{}",
        unread.len(),
        unread.join("\n")
    );
    let missing: Vec<_> = PRODUCTION_ONLY
        .iter()
        .filter(|name| !worst.contains_key(*name))
        .collect();
    assert!(
        missing.is_empty(),
        "the trace has no row for {missing:?}: the bound this test holds is gone or renamed"
    );
    let over: Vec<String> = PRODUCTION_ONLY
        .iter()
        .filter_map(|name| worst.get(name).map(|w| (name, w)))
        .filter(|(_, w)| w.ratio > MARGIN || w.bound)
        .map(|(name, w)| {
            format!(
                "{name}: {} of {} ({:.4}, cut {}) at {}",
                w.used, w.limit, w.ratio, w.bound, w.at
            )
        })
        .collect();
    assert!(
        over.is_empty(),
        "a production-only x86 work bound is past half its limit on a real dump module:\n{}",
        over.join("\n")
    );
}
