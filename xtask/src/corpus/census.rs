//! Task K2: the objects comparator. rdex's object census of one dump
//! (`rdex::objects`, written into the facts by `corpus_facts`) against the
//! witness's truth, **per location and per state**, never pooled:
//!
//! - **recall per location** (`heap`, `stack`, `global`, `pool`, `array`,
//!   `embedded`): of the truth's live objects whose vptr words the dump
//!   holds, how many rdex reports at their start, in the state the truth
//!   gives them, and with which class: exact, "at least" a class of the
//!   object's destructor chain, or wrong;
//! - **precision per state and tier**: of rdex's objects whose class is the
//!   witness's own (the truth knows no other), how many are right;
//! - **stale accuracy**: of the truth's freed objects, how many rdex reports
//!   stale, how many live (the one error the method forbids outright), how
//!   many otherwise or not at all;
//! - **reachability**: for each way the truth says an object is referenced
//!   (from the program's data, from nowhere, as a root itself), how many rdex
//!   reached; and, as it occurs, which roots rdex reached its objects from
//!   (a thread's registers among them: reported, never a required case);
//! - **the falsifier**, rule B of `docs/superpowers/plans/2026-10-02-k2-objects-method.md`:
//!   "a vptr at a busy block's start" alone, computed here from the census's
//!   raw candidate words and rdex's heap blocks, with the same recall and
//!   precision;
//! - **the reachability ablation**, the method's second falsifier ("if
//!   reachability adds no precision over heap context plus MI consistency,
//!   drop it"): every census object's tier recomputed with its
//!   `object.reach.*` proofs removed, by rdex's own rule (`tier_of` in
//!   `rdex/src/objects/mod.rs`: proven never counts a reach proof, so only
//!   the observed/candidate split can move), and the precision per state
//!   and tier again under that tier. Reachability changes no state, class
//!   or start, so this measures labels only, and says how many moved.
//!
//! Two cases are set apart by name rather than judged, and nothing else is:
//!
//! - **a freed record reused by a live object**: the witness freed an object
//!   and a later allocation of the same size got the same slot, so the truth
//!   lists the address both as freed and as the start of a live object (of
//!   any class). The live record is the dump's state; the freed one is
//!   superseded and left out of the stale accounting and of "freed reported
//!   live" (`Stale::reused`);
//! - **a lifecycle rdex could not decide**: an object reported `live` with
//!   `object.lifecycle.unknown` (its thread's stack pointer is not in the
//!   dump) whose truth state is `in_construction` or `in_destruction` is
//!   neither right nor wrong (`lifecycle_unknown`). Any other state reported
//!   for such an object is judged as usual.
//!
//! The census's own refusals (`crefusal`, `PE0190`..`PE0194`) are counted
//! by code.
//!
//! Counts only: no address leaves this module.

use std::collections::{BTreeMap, BTreeSet};

use super::compare::truth_width;
use super::dumpfacts::{CensusObject, Facts};
use super::truth::{LiveObject, Truth};

/// One location's recall.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Recall {
    /// The truth's live objects there.
    pub truth: usize,
    /// Of those, objects some vptr word of which the dump does not hold:
    /// not compared (the truth is the dump's memory list).
    pub not_captured: usize,
    /// Reported at their start, in any state but unverified.
    pub found: usize,
    /// Of `found`, in the state the truth gives them.
    pub state_right: usize,
    /// Of `found`, reported `live` with `object.lifecycle.unknown` for an
    /// object the truth has in construction or destruction: the state not
    /// judged.
    pub lifecycle_unknown: usize,
    /// Of `found`, the class named exactly.
    pub class_exact: usize,
    /// Of `found`, "at least" a class of the object's destructor chain.
    pub class_at_least: usize,
    /// Of `found`, a class that is neither.
    pub class_wrong: usize,
}

impl Recall {
    /// The objects compared.
    pub(crate) fn compared(&self) -> usize {
        self.truth - self.not_captured
    }
}

/// One state's (or tier's) precision.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Precision {
    /// Reported, with the witness's own class.
    pub reported: usize,
    pub right: usize,
    pub wrong: usize,
    /// Stale objects at no address the truth knows (a dead stack frame's
    /// temporaries, the CRT's remains): not judged.
    pub unjudged: usize,
    /// `live` with `object.lifecycle.unknown` for an object the truth has
    /// in construction or destruction: not judged.
    pub lifecycle_unknown: usize,
}

impl Precision {
    /// `right / (right + wrong)`, or `None` when nothing was judged.
    pub(crate) fn ratio(&self) -> Option<f64> {
        let judged = self.right + self.wrong;
        (judged > 0).then(|| self.right as f64 / judged as f64)
    }

    fn add(&mut self, q: &Precision) {
        self.reported += q.reported;
        self.right += q.right;
        self.wrong += q.wrong;
        self.unjudged += q.unjudged;
        self.lifecycle_unknown += q.lifecycle_unknown;
    }
}

/// The truth's freed objects against the census.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Stale {
    pub freed: usize,
    /// Of `freed`, records at the start of a live object of the truth: the
    /// slot was reused, the freed record is superseded and not compared.
    pub reused: usize,
    /// No probed word of the object is in the dump.
    pub not_captured: usize,
    pub as_stale: usize,
    /// Reported live: the error the method forbids.
    pub as_live: usize,
    /// Reported in another state (by name).
    pub as_other: BTreeMap<String, usize>,
    /// Not reported, or only as an unverified word.
    pub missed: usize,
}

/// The census of one dump against its truth.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct CensusReport {
    /// The facts carry a census.
    pub present: bool,
    /// The census's own status line (`ok`, or the refusal's code).
    pub status: String,
    pub candidates: u64,
    pub unverified: u64,
    /// The census's refusals, by code.
    pub refusals: BTreeMap<String, usize>,
    /// By location.
    pub recall: BTreeMap<String, Recall>,
    /// By `(state, tier)`.
    pub precision: BTreeMap<(String, String), Precision>,
    /// Why each wrong report was wrong, by reason.
    pub wrong: BTreeMap<String, usize>,
    pub stale: Stale,
    /// Per truth reach (`referenced`, `leaked`, `self`,
    /// `embedded`): `(found, reached by a reach proof)`.
    pub reach: BTreeMap<String, (usize, usize)>,
    /// The roots rdex reached its found objects from, by the reach proof's
    /// rule id (`object.reach.register`, `object.reach.stack`, ...): what
    /// occurs, counted; no root kind is expected.
    pub reached_from: BTreeMap<String, usize>,
    /// Census objects whose class is not the witness's own: not judged.
    pub outside: usize,
    /// Rule B's recall, by location.
    pub b_recall: BTreeMap<String, Recall>,
    /// Rule B's precision (it has one state, live).
    pub b_precision: Precision,
    /// Why each of B's wrong reports was wrong.
    pub b_wrong: BTreeMap<String, usize>,
    /// The reachability ablation: precision by `(state, tier)` with each
    /// object's tier recomputed without its reach proofs.
    pub precision_no_reach: BTreeMap<(String, String), Precision>,
    /// Of every census object of the truth's width (the witness's classes
    /// or not), how its tier moves when the reach proofs are removed, by
    /// `from->to` (unchanged ones under `tier->tier`).
    pub reach_tier_moves: BTreeMap<String, usize>,
}

impl CensusReport {
    /// The truth objects compared: what `corpus-check` counts as this
    /// comparator's units (zero without a census).
    pub(crate) fn units(&self) -> usize {
        if !self.present {
            return 0;
        }
        self.recall.values().map(Recall::compared).sum::<usize>()
            + (self.stale.freed - self.stale.reused - self.stale.not_captured)
    }

    /// The matched objects: what an injection that drops one must lower.
    pub(crate) fn found(&self) -> usize {
        self.recall.values().map(|r| r.found).sum()
    }

    /// The truth objects compared and not found: what that injection must
    /// raise.
    pub(crate) fn missed(&self) -> usize {
        self.recall.values().map(Recall::compared).sum::<usize>() - self.found()
    }

    /// Precision of one state over every tier.
    pub(crate) fn state_precision(&self, state: &str) -> Precision {
        let mut p = Precision::default();
        for ((s, _), q) in &self.precision {
            if s == state {
                p.add(q);
            }
        }
        p
    }

    /// Precision of one tier over every state.
    pub(crate) fn tier_precision(&self, tier: &str) -> Precision {
        let mut p = Precision::default();
        for ((_, t), q) in &self.precision {
            if t == tier {
                p.add(q);
            }
        }
        p
    }

    /// The method's requirements this dump's census breaks, by name: the
    /// proven tier below 100%, the live state below 99.5%, a freed object
    /// reported live.
    pub(crate) fn violations(&self) -> Vec<String> {
        let mut v = Vec::new();
        if !self.present {
            return v;
        }
        let proven = self.tier_precision("proven");
        if proven.wrong > 0 {
            v.push(format!(
                "the proven tier is wrong {} times in {} (the method requires 100%)",
                proven.wrong,
                proven.right + proven.wrong
            ));
        }
        let live = self.state_precision("live");
        if let Some(r) = live.ratio()
            && r < LIVE_PRECISION_FLOOR
        {
            v.push(format!(
                "the live state's precision is {:.2}% ({} wrong of {}; the method requires {:.1}%)",
                r * 100.0,
                live.wrong,
                live.right + live.wrong,
                LIVE_PRECISION_FLOOR * 100.0
            ));
        }
        if self.stale.as_live > 0 {
            v.push(format!(
                "{} freed object(s) reported live (the method forbids it)",
                self.stale.as_live
            ));
        }
        if self.candidates > 0 && self.units() > 0 && self.found() == 0 {
            v.push(format!(
                "the census found none of the {} truth objects it could compare",
                self.units()
            ));
        }
        v
    }
}

/// The method's floor on the live state's precision on the witness.
pub(crate) const LIVE_PRECISION_FLOOR: f64 = 0.995;

/// The state rdex should report for a truth object.
pub(crate) fn expected_state(o: &LiveObject) -> &'static str {
    match (o.state.as_str(), o.storage.as_str()) {
        ("in_construction", _) => "in_construction",
        ("in_destruction", _) => "in_destruction",
        (_, "embedded") => "embedded",
        (_, "array") => "array_element",
        _ => "live",
    }
}

/// The proof rdex attaches when a thread's stack pointer is missing and it
/// could not decide construction or destruction.
pub(crate) const LIFECYCLE_UNKNOWN: &str = "object.lifecycle.unknown";

/// Whether `o`'s state is set apart rather than judged against `want`:
/// reported `live` with [`LIFECYCLE_UNKNOWN`] for an object the truth has
/// in construction or destruction. Nothing else is excused.
pub(crate) fn lifecycle_not_judged(o: &CensusObject, want: &str) -> bool {
    o.state == "live"
        && matches!(want, "in_construction" | "in_destruction")
        && o.proofs.iter().any(|p| p == LIFECYCLE_UNKNOWN)
}

/// `o`'s tier with its `object.reach.*` proofs removed, by rdex's own rule
/// (`tier_of` in `rdex/src/objects/mod.rs`). The proven rule reads MI
/// consistency, the vfptr count, a context proof, lifecycle and an unbounded
/// stack, never a reach proof, so a proven object stays proven; otherwise an
/// unbounded stack object is a candidate, two proofs or more are observed,
/// and one is a candidate.
pub(crate) fn tier_without_reach(o: &CensusObject) -> &'static str {
    if o.tier == "proven" {
        return "proven";
    }
    let proofs: Vec<&String> = o
        .proofs
        .iter()
        .filter(|p| !p.starts_with("object.reach"))
        .collect();
    if proofs.iter().any(|p| *p == "object.stack.unbounded") {
        "candidate"
    } else if proofs.len() >= 2 {
        "observed"
    } else {
        "candidate"
    }
}

/// How an object's verdict lands in a [`Precision`].
enum Outcome {
    Right,
    Wrong(String),
    Unjudged,
    Lifecycle,
}

impl Precision {
    fn count(&mut self, outcome: &Outcome) {
        self.reported += 1;
        match outcome {
            Outcome::Right => self.right += 1,
            Outcome::Wrong(_) => self.wrong += 1,
            Outcome::Unjudged => self.unjudged += 1,
            Outcome::Lifecycle => self.lifecycle_unknown += 1,
        }
    }
}

/// The census of `f` against `t` (see the module doc).
pub(crate) fn census(f: &Facts, t: &Truth) -> CensusReport {
    let Some(c) = &f.census else {
        return CensusReport::default();
    };
    let width = truth_width(t);
    let mut r = CensusReport {
        present: true,
        status: c.status.clone(),
        candidates: c.candidates,
        unverified: c.unverified,
        ..CensusReport::default()
    };
    for (code, _) in &c.refusals {
        *r.refusals.entry(code.clone()).or_default() += 1;
    }
    let live_at: BTreeMap<u64, &LiveObject> = t.objects.iter().map(|o| (o.address, o)).collect();
    // A freed record at a live object's start was reused by it (the heap
    // handed the slot back): superseded, not a freed object of the dump.
    let reused = |fr: &super::truth::FreedObject| live_at.contains_key(&fr.address);
    // The witness's own image: only its classes are the truth's.
    let module = t
        .modules
        .iter()
        .find(|m| m.base == t.image_base)
        .map_or((t.image_base, t.image_base), |m| (m.base, m.base + m.size));
    let in_module = |va: u64| module.0 <= va && va < module.1;
    let mut class_of: BTreeMap<u64, &str> = BTreeMap::new();
    for v in &t.vftables {
        class_of.entry(v.value).or_insert(v.class.as_str());
    }
    for o in &t.objects {
        for v in &o.vfptrs {
            class_of.entry(v.value).or_insert(o.class.as_str());
        }
    }
    // Every class on any of a class's destructor chains.
    let mut chain_of: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for ((class, _), chain) in &t.chains {
        let e = chain_of.entry(class.as_str()).or_default();
        e.insert(class.as_str());
        e.extend(chain.iter().map(String::as_str));
    }
    let captured = |o: &LiveObject| {
        o.vfptrs
            .iter()
            .all(|v| matches!(f.words.get(&(o.address + v.offset)), Some(Some(_))))
    };
    let objects: BTreeMap<u64, &CensusObject> = c
        .objects
        .iter()
        .filter(|o| o.width == width && o.state != "unverified")
        .map(|o| (o.start, o))
        .collect();
    let class_name = |va: Option<u64>| va.and_then(|va| class_of.get(&va).copied());

    // Recall, per location, and reachability.
    for o in &t.objects {
        let rec = r.recall.entry(o.location().to_string()).or_default();
        rec.truth += 1;
        if !captured(o) {
            rec.not_captured += 1;
            continue;
        }
        let Some(found) = objects.get(&o.address) else {
            continue;
        };
        rec.found += 1;
        let want = expected_state(o);
        if found.state == want {
            rec.state_right += 1;
        } else if lifecycle_not_judged(found, want) {
            rec.lifecycle_unknown += 1;
        }
        match (class_name(found.class_vftable), found.exactness.as_str()) {
            (Some(name), "exact") if name == o.class => rec.class_exact += 1,
            (Some(name), "at_least")
                if name == o.class
                    || chain_of
                        .get(o.class.as_str())
                        .is_some_and(|chain| chain.contains(name)) =>
            {
                rec.class_at_least += 1
            }
            _ => rec.class_wrong += 1,
        }
        let reach = r.reach.entry(o.reach.clone()).or_default();
        reach.0 += 1;
        if found.proofs.iter().any(|p| p.starts_with("object.reach")) {
            reach.1 += 1;
        }
        for p in found
            .proofs
            .iter()
            .filter(|p| p.starts_with("object.reach"))
        {
            *r.reached_from.entry(p.clone()).or_default() += 1;
        }
    }

    // Precision, per state and tier.
    let freed_at = |a: u64| {
        t.freed
            .iter()
            .any(|fr| !reused(fr) && fr.address <= a && a < fr.address + fr.size.max(1))
    };
    let decoys: BTreeSet<u64> = t.decoys.iter().map(|d| d.address).collect();
    for o in c
        .objects
        .iter()
        .filter(|o| o.width == width && o.state != "unverified")
    {
        let ablated = tier_without_reach(o);
        *r.reach_tier_moves
            .entry(format!("{}->{ablated}", o.tier))
            .or_default() += 1;
        // A class the truth never named is not the witness's. The module
        // also holds the compiler's own classes; judging those as the
        // witness's objects invents failures the truth cannot refute.
        if !o.class_vftable.is_some_and(|va| class_of.contains_key(&va)) {
            r.outside += 1;
            continue;
        }
        let outcome = if let Some(truth) = live_at.get(&o.start) {
            let want = expected_state(truth);
            if o.state == want {
                Outcome::Right
            } else if lifecycle_not_judged(o, want) {
                Outcome::Lifecycle
            } else {
                Outcome::Wrong(format!("{} for a {want} object", o.state))
            }
        } else if freed_at(o.start) {
            let on_free = f
                .blocks
                .iter()
                .any(|b| b.width == width && b.state == "free" && b.user == Some(o.start));
            if o.state == "stale" {
                Outcome::Right
            } else if o.state == "live" && !on_free {
                // The block is busy: a later allocation reused a record the
                // witness still lists as freed. Not judged either way.
                Outcome::Unjudged
            } else {
                Outcome::Wrong(format!("{} for a freed object", o.state))
            }
        } else if decoys.contains(&o.start) {
            Outcome::Wrong(format!("{} for a decoy", o.state))
        } else if o.state == "stale" {
            Outcome::Unjudged
        } else {
            Outcome::Wrong(format!("{} at no object of the truth", o.state))
        };
        r.precision
            .entry((o.state.clone(), o.tier.clone()))
            .or_default()
            .count(&outcome);
        r.precision_no_reach
            .entry((o.state.clone(), ablated.to_string()))
            .or_default()
            .count(&outcome);
        if let Outcome::Wrong(why) = outcome {
            *r.wrong.entry(format!("{} {why}", o.tier)).or_default() += 1;
        }
    }

    // Stale accuracy.
    let offsets = super::run::class_offsets(t);
    for fr in &t.freed {
        r.stale.freed += 1;
        if reused(fr) {
            r.stale.reused += 1;
            continue;
        }
        let offs = offsets
            .get(fr.class.as_str())
            .cloned()
            .unwrap_or_else(|| vec![0]);
        if offs
            .iter()
            .all(|off| !matches!(f.words.get(&(fr.address + off)), Some(Some(_))))
        {
            r.stale.not_captured += 1;
            continue;
        }
        let end = fr.address + fr.size.max(1);
        let here: Vec<&&CensusObject> = objects.range(fr.address..end).map(|(_, o)| o).collect();
        // A live report is the forbidden one when its own block is free.
        // A busy block inside a freed record is a later allocation that
        // reused the memory (the witness's freed list keeps the old
        // object; HeapWalk's flag on the block is busy).
        let live_on_free = here.iter().any(|o| {
            o.state == "live"
                && f.blocks
                    .iter()
                    .any(|b| b.width == width && b.state == "free" && b.user == Some(o.start))
        });
        if live_on_free {
            r.stale.as_live += 1;
        } else if here.iter().any(|o| o.state == "stale") {
            r.stale.as_stale += 1;
        } else if let Some(o) = here.first() {
            *r.stale.as_other.entry(o.state.clone()).or_default() += 1;
        } else {
            r.stale.missed += 1;
        }
    }

    // Rule B: a vptr word at a busy block's start, alone.
    let busy_starts: BTreeSet<u64> = f
        .blocks
        .iter()
        .filter(|b| b.width == width && b.state == "busy")
        .filter_map(|b| b.user)
        .collect();
    let b_objects: BTreeMap<u64, u64> = c
        .words
        .iter()
        .filter(|(w, address, _)| *w == width && busy_starts.contains(address))
        .map(|&(_, address, value)| (address, value))
        .collect();
    for o in &t.objects {
        let rec = r.b_recall.entry(o.location().to_string()).or_default();
        rec.truth += 1;
        if !captured(o) {
            rec.not_captured += 1;
            continue;
        }
        let Some(&value) = b_objects.get(&o.address) else {
            continue;
        };
        rec.found += 1;
        if expected_state(o) == "live" {
            rec.state_right += 1;
        }
        // B names the class the word's vftable belongs to, "at least".
        match class_of.get(&value) {
            Some(&name) if name == o.class => rec.class_exact += 1,
            Some(&name)
                if chain_of
                    .get(o.class.as_str())
                    .is_some_and(|chain| chain.contains(name)) =>
            {
                rec.class_at_least += 1
            }
            _ => rec.class_wrong += 1,
        }
    }
    for (&address, &value) in &b_objects {
        if !in_module(value) {
            continue;
        }
        r.b_precision.reported += 1;
        let verdict = if let Some(truth) = live_at.get(&address) {
            let want = expected_state(truth);
            if want == "live" {
                Ok(())
            } else {
                Err(format!("live for a {want} object"))
            }
        } else if freed_at(address) {
            Err("live for a freed object".to_string())
        } else if decoys.contains(&address) {
            Err("live for a decoy".to_string())
        } else {
            Err("live at no object of the truth".to_string())
        };
        match verdict {
            Ok(()) => r.b_precision.right += 1,
            Err(why) => {
                r.b_precision.wrong += 1;
                *r.b_wrong.entry(why).or_default() += 1;
            }
        }
    }
    r
}

/// The report's lines, for `corpus-check`.
pub(crate) fn render(r: &CensusReport) -> String {
    use std::fmt::Write as _;
    let mut s = String::new();
    if !r.present {
        s.push_str("SKIPPED: the facts carry no census");
        return s;
    }
    let pct = |n: usize, d: usize| {
        if d == 0 {
            "-".to_string()
        } else {
            format!("{:.1}%", n as f64 * 100.0 / d as f64)
        }
    };
    let _ = write!(
        s,
        "status {}, {} candidate words, {} unverified, {} objects outside the witness's classes, refusals {:?}",
        r.status, r.candidates, r.unverified, r.outside, r.refusals
    );
    for (location, rec) in &r.recall {
        let _ = write!(
            s,
            "\n       recall {location}: {}/{} found ({}; {} not captured), state right {}, state not judged (lifecycle unknown) {}, class exact {} at-least {} wrong {}",
            rec.found,
            rec.compared(),
            pct(rec.found, rec.compared()),
            rec.not_captured,
            rec.state_right,
            rec.lifecycle_unknown,
            rec.class_exact,
            rec.class_at_least,
            rec.class_wrong
        );
    }
    for ((state, tier), p) in &r.precision {
        let _ = write!(
            s,
            "\n       precision {state}/{tier}: {} right of {} judged ({}), {} unjudged, {} not judged (lifecycle unknown)",
            p.right,
            p.right + p.wrong,
            pct(p.right, p.right + p.wrong),
            p.unjudged,
            p.lifecycle_unknown
        );
    }
    if !r.wrong.is_empty() {
        let _ = write!(s, "\n       wrong: {:?}", r.wrong);
    }
    let _ = write!(
        s,
        "\n       stale: {} freed ({} reused by a live object, {} not captured): {} stale, {} LIVE, other {:?}, {} missed",
        r.stale.freed,
        r.stale.reused,
        r.stale.not_captured,
        r.stale.as_stale,
        r.stale.as_live,
        r.stale.as_other,
        r.stale.missed
    );
    let _ = write!(
        s,
        "\n       reach (found, reached): {:?}; reached from: {:?}",
        r.reach, r.reached_from
    );
    for (location, rec) in &r.b_recall {
        let _ = write!(
            s,
            "\n       B recall {location}: {}/{} found ({}), state right {}, class exact {} at-least {} wrong {}",
            rec.found,
            rec.compared(),
            pct(rec.found, rec.compared()),
            rec.state_right,
            rec.class_exact,
            rec.class_at_least,
            rec.class_wrong
        );
    }
    let _ = write!(
        s,
        "\n       B precision: {} right of {} ({}); wrong {:?}",
        r.b_precision.right,
        r.b_precision.right + r.b_precision.wrong,
        pct(
            r.b_precision.right,
            r.b_precision.right + r.b_precision.wrong
        ),
        r.b_wrong
    );
    let _ = write!(
        s,
        "
       ablation without reach: tier moves {:?}",
        r.reach_tier_moves
    );
    for ((state, tier), p) in &r.precision_no_reach {
        let _ = write!(
            s,
            "
       ablated precision {state}/{tier}: {} right of {} judged ({}), {} unjudged, {} not judged (lifecycle unknown)",
            p.right,
            p.right + p.wrong,
            pct(p.right, p.right + p.wrong),
            p.unjudged,
            p.lifecycle_unknown
        );
    }
    s
}

/// The census's own line for a dump with no truth (a real process): its
/// status, its objects by state and tier, and its refusals by code.
/// Counts only.
pub(crate) fn summary(f: &Facts) -> String {
    let Some(c) = &f.census else {
        return "SKIPPED: the facts carry no census".to_string();
    };
    let mut states: BTreeMap<(&str, &str), usize> = BTreeMap::new();
    for o in &c.objects {
        *states
            .entry((o.state.as_str(), o.tier.as_str()))
            .or_default() += 1;
    }
    let mut refusals: BTreeMap<&str, usize> = BTreeMap::new();
    for (code, _) in &c.refusals {
        *refusals.entry(code.as_str()).or_default() += 1;
    }
    let mut moves: BTreeMap<String, usize> = BTreeMap::new();
    for o in &c.objects {
        *moves
            .entry(format!("{}->{}", o.tier, tier_without_reach(o)))
            .or_default() += 1;
    }
    format!(
        "status {}, {} candidate words, {} unverified, {} objects (state, tier) {states:?}, refusals {refusals:?}; ablation without reach: tier moves {moves:?}",
        c.status,
        c.candidates,
        c.unverified,
        c.objects.len()
    )
}

/// The injection for this comparator: one census object that matches a
/// truth object dropped. `None` when none matches.
pub(crate) fn drop_matched_object(f: &mut Facts, t: &Truth) -> Option<String> {
    let width = truth_width(t);
    let addresses: BTreeSet<u64> = t.objects.iter().map(|o| o.address).collect();
    let census = f.census.as_mut()?;
    let at = census.objects.iter().position(|o| {
        o.width == width && o.state != "unverified" && addresses.contains(&o.start)
    })?;
    census.objects.remove(at);
    Some("dropped one census object that matched a truth object".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::corpus::dumpfacts::{BlockFact, CensusFacts};
    use crate::corpus::truth::{Decoy, FreedObject, Module, Vfptr};

    const IMAGE: u64 = 0x40_0000;
    const CIRCLE: u64 = IMAGE + 0x1000;
    const SHAPE: u64 = IMAGE + 0x1100;
    const HEAP: u64 = 0x50_0000;

    fn object(address: u64, storage: &str, state: &str) -> LiveObject {
        LiveObject {
            address,
            class: "Circle".into(),
            storage: storage.into(),
            size: 0x18,
            vfptrs: vec![Vfptr {
                offset: 0,
                value: CIRCLE,
                rva: 0x1000,
            }],
            state: state.into(),
            reach: "referenced".into(),
            container: 0,
            index: -1,
        }
    }

    fn cobject(start: u64, state: &str, tier: &str, class: u64, exactness: &str) -> CensusObject {
        CensusObject {
            width: 64,
            start,
            state: state.into(),
            tier: tier.into(),
            location: "heap".into(),
            class_vftable: Some(class),
            exactness: exactness.into(),
            proofs: vec!["object.heap".into(), "object.reach".into()],
        }
    }

    /// A truth of three live heap objects, one freed, one decoy; facts whose
    /// census finds all three, the freed one stale, and nothing at the decoy.
    fn world() -> (Facts, Truth) {
        let mut t = Truth {
            arch: "x64".into(),
            pointer_bytes: 8,
            pid: 1,
            image_base: IMAGE,
            heaps: vec![HEAP],
            walk: vec![],
            walk_after: vec![],
            objects: vec![
                object(HEAP + 0x10, "heap", "live"),
                object(HEAP + 0x40, "heap", "live"),
                object(HEAP + 0x70, "stack", "live"),
            ],
            freed: vec![FreedObject {
                address: HEAP + 0x100,
                class: "Circle".into(),
                storage: "heap".into(),
                size: 0x18,
            }],
            globals: vec![],
            decoys: vec![Decoy {
                address: HEAP + 0x200,
                value: CIRCLE,
                class: "Circle".into(),
            }],
            arrays: vec![],
            vftables: vec![],
            chains: BTreeMap::new(),
            modules: vec![Module {
                path: "w.exe".into(),
                base: IMAGE,
                size: 0x10000,
            }],
            threads: vec![1],
            threads_after: vec![1],
        };
        t.vftables.push(crate::corpus::truth::Vftable {
            class: "Shape".into(),
            offset: 0,
            value: SHAPE,
        });
        t.chains
            .insert(("Circle".into(), 0), vec!["Circle".into(), "Shape".into()]);
        let mut f = Facts::default();
        for a in [HEAP + 0x10, HEAP + 0x40, HEAP + 0x70, HEAP + 0x200] {
            f.words.insert(a, Some(CIRCLE));
        }
        f.words.insert(HEAP + 0x100, Some(SHAPE));
        for (user, state) in [
            (HEAP + 0x10, "busy"),
            (HEAP + 0x40, "busy"),
            (HEAP + 0x100, "free"),
            (HEAP + 0x200, "busy"),
        ] {
            f.blocks.push(BlockFact {
                width: 64,
                heap: HEAP,
                address: user - 0x10,
                user: Some(user),
                user_size: Some(0x18),
                size: 0x30,
                state: state.into(),
                origin: "backend".into(),
            });
        }
        f.census = Some(CensusFacts {
            status: "ok".into(),
            candidates: 5,
            unverified: 1,
            objects: vec![
                cobject(HEAP + 0x10, "live", "proven", CIRCLE, "exact"),
                cobject(HEAP + 0x40, "live", "observed", CIRCLE, "exact"),
                cobject(HEAP + 0x70, "live", "candidate", CIRCLE, "exact"),
                cobject(HEAP + 0x100, "stale", "candidate", SHAPE, "at_least"),
            ],
            words: vec![
                (64, HEAP + 0x10, CIRCLE),
                (64, HEAP + 0x40, CIRCLE),
                (64, HEAP + 0x70, CIRCLE),
                (64, HEAP + 0x100, SHAPE),
                (64, HEAP + 0x200, CIRCLE),
            ],
            refusals: vec![],
        });
        (f, t)
    }

    #[test]
    fn a_census_that_matches_its_truth_is_right_everywhere() {
        let (f, t) = world();
        let r = census(&f, &t);
        assert!(r.present);
        assert_eq!(r.recall["heap"].found, 2);
        assert_eq!(r.recall["heap"].class_exact, 2);
        assert_eq!(r.recall["stack"].found, 1);
        assert_eq!(r.stale.as_stale, 1);
        assert_eq!(r.stale.as_live, 0);
        assert_eq!(r.state_precision("live").wrong, 0);
        assert_eq!(r.state_precision("stale").right, 1);
        assert!(r.violations().is_empty(), "{:?}", r.violations());
        // B finds the two heap objects and the decoy, not the stack one.
        assert_eq!(r.b_recall["heap"].found, 2);
        assert_eq!(r.b_recall["stack"].found, 0);
        assert_eq!(r.b_precision.wrong, 1);
        assert_eq!(r.b_wrong["live for a decoy"], 1);
        assert_eq!(r.units(), 4);
    }

    /// A present census that names no truth object is a failed comparison,
    /// not a quiet zero. Facts with no census line still compare nothing.
    #[test]
    fn a_census_that_finds_nothing_fails() {
        let (mut f, t) = world();
        let c = f.census.as_mut().unwrap();
        c.objects.clear();
        let r = census(&f, &t);
        assert!(r.found() == 0 && r.units() > 0);
        assert!(
            r.violations().iter().any(|s| s.contains("found none")),
            "{:?}",
            r.violations()
        );
    }

    /// The comparator fails when it compared nothing: facts without a census
    /// compare no unit (so `corpus-check`'s "nothing compared" verdict and
    /// its skip by reason are what a run without the census meets).
    #[test]
    fn facts_without_a_census_compare_nothing() {
        let (mut f, t) = world();
        f.census = None;
        let r = census(&f, &t);
        assert!(!r.present);
        assert_eq!(r.units(), 0);
        assert!(render(&r).contains("SKIPPED"));
    }

    #[test]
    fn each_wrong_answer_is_reported_by_name() {
        let (mut f, t) = world();
        let c = f.census.as_mut().unwrap();
        // A freed object reported live, at the proven tier.
        c.objects[3].state = "live".into();
        c.objects[3].tier = "proven".into();
        // The decoy reported live.
        c.objects
            .push(cobject(HEAP + 0x200, "live", "candidate", CIRCLE, "exact"));
        // A stack object with the wrong class.
        c.objects[2].class_vftable = Some(SHAPE);
        let r = census(&f, &t);
        assert_eq!(r.stale.as_live, 1);
        assert_eq!(r.wrong["proven live for a freed object"], 1);
        assert_eq!(r.wrong["candidate live for a decoy"], 1);
        assert_eq!(r.recall["stack"].class_wrong, 1);
        let v = r.violations();
        assert!(v.iter().any(|s| s.contains("proven tier")), "{v:?}");
        assert!(v.iter().any(|s| s.contains("reported live")), "{v:?}");
        assert!(
            v.iter().any(|s| s.contains("live state's precision")),
            "{v:?}"
        );
    }

    /// A freed record at a live object's start is the slot reused by that
    /// object: superseded, counted as reused, never "freed reported live",
    /// even when HeapWalk's flag on the block says free. A live report at a
    /// freed record that no live object starts at stays the forbidden error.
    #[test]
    fn a_freed_record_reused_by_a_live_object_is_superseded() {
        let (mut f, mut t) = world();
        // A live object of another class took the freed slot.
        let mut square = object(HEAP + 0x100, "heap", "live");
        square.class = "Square".into();
        square.vfptrs[0].value = SHAPE;
        t.objects.push(square);
        let c = f.census.as_mut().unwrap();
        c.objects[3] = cobject(HEAP + 0x100, "live", "proven", SHAPE, "exact");
        let r = census(&f, &t);
        assert_eq!(r.stale.freed, 1);
        assert_eq!(r.stale.reused, 1);
        assert_eq!(r.stale.as_live, 0);
        assert_eq!(r.stale.as_stale + r.stale.missed, 0);
        assert!(r.wrong.is_empty(), "{:?}", r.wrong);
        assert_eq!(r.recall["heap"].found, 3);
        assert!(r.violations().is_empty(), "{:?}", r.violations());
        assert!(render(&r).contains("1 reused by a live object"));
        // The superseded record is not a unit: three heap objects and the
        // stack one, no freed one.
        assert_eq!(r.units(), 4);

        // A second freed record whose start no live object holds (one lies
        // inside it): a live report on its free block is still forbidden.
        t.freed.push(FreedObject {
            address: HEAP + 0x300,
            class: "Circle".into(),
            storage: "heap".into(),
            size: 0x30,
        });
        t.objects.push(object(HEAP + 0x308, "heap", "live"));
        f.words.insert(HEAP + 0x300, Some(CIRCLE));
        f.words.insert(HEAP + 0x308, Some(CIRCLE));
        f.blocks.push(BlockFact {
            width: 64,
            heap: HEAP,
            address: HEAP + 0x2f0,
            user: Some(HEAP + 0x300),
            user_size: Some(0x30),
            size: 0x40,
            state: "free".into(),
            origin: "backend".into(),
        });
        let c = f.census.as_mut().unwrap();
        c.objects
            .push(cobject(HEAP + 0x300, "live", "proven", CIRCLE, "exact"));
        let r = census(&f, &t);
        assert_eq!(r.stale.reused, 1);
        assert_eq!(r.stale.as_live, 1);
        assert_eq!(r.wrong["proven live for a freed object"], 1);
        assert!(
            r.violations().iter().any(|s| s.contains("reported live")),
            "{:?}",
            r.violations()
        );
    }

    /// `live` with `object.lifecycle.unknown` for an object the truth has in
    /// construction or destruction is neither right nor wrong; without the
    /// proof, or in another state, it is wrong; for a live object it is
    /// right.
    #[test]
    fn a_lifecycle_rdex_could_not_decide_is_not_judged() {
        let (mut f, mut t) = world();
        t.objects[0].state = "in_construction".into();
        t.objects[1].state = "in_destruction".into();
        let c = f.census.as_mut().unwrap();
        for o in &mut c.objects[..3] {
            o.proofs.push(LIFECYCLE_UNKNOWN.into());
        }
        let r = census(&f, &t);
        assert_eq!(r.recall["heap"].found, 2);
        assert_eq!(r.recall["heap"].state_right, 0);
        assert_eq!(r.recall["heap"].lifecycle_unknown, 2);
        // The stack object is live in the truth: its live state is right.
        assert_eq!(r.recall["stack"].state_right, 1);
        assert_eq!(r.recall["stack"].lifecycle_unknown, 0);
        let live = r.state_precision("live");
        assert_eq!((live.right, live.wrong, live.lifecycle_unknown), (1, 0, 2));
        assert!(r.wrong.is_empty(), "{:?}", r.wrong);
        assert!(r.violations().is_empty(), "{:?}", r.violations());
        let text = render(&r);
        assert!(
            text.contains("state not judged (lifecycle unknown) 2"),
            "{text}"
        );
        assert!(
            text.contains("precision live/proven: 0 right of 0 judged (-), 0 unjudged, 1 not judged (lifecycle unknown)"),
            "{text}"
        );

        // Without the proof, the same report is wrong.
        let (mut g, _) = world();
        let gc = g.census.as_mut().unwrap();
        gc.objects[0].proofs.retain(|p| p != LIFECYCLE_UNKNOWN);
        let r = census(&g, &t);
        assert_eq!(r.recall["heap"].lifecycle_unknown, 0);
        assert_eq!(r.wrong["proven live for a in_construction object"], 1);
        assert_eq!(r.wrong["observed live for a in_destruction object"], 1);

        // With the proof but another state, it is judged as usual.
        let c = f.census.as_mut().unwrap();
        c.objects[0].state = "in_destruction".into();
        let r = census(&f, &t);
        assert_eq!(r.recall["heap"].lifecycle_unknown, 1);
        assert_eq!(
            r.wrong["proven in_destruction for a in_construction object"],
            1
        );
    }

    /// The census's refusals are counted by code, in the witness's census
    /// line and in the line of a dump without truth.
    #[test]
    fn the_census_refusals_are_reported_by_code() {
        let (mut f, t) = world();
        let c = f.census.as_mut().unwrap();
        c.refusals = vec![
            ("PE0191".into(), "thread 7 32-bit stack".into()),
            ("PE0191".into(), "thread 9 32-bit stack".into()),
            ("PE0193".into(), "stack 1000".into()),
        ];
        let r = census(&f, &t);
        assert_eq!(r.refusals["PE0191"], 2);
        assert_eq!(r.refusals["PE0193"], 1);
        assert!(
            render(&r).contains(r#"refusals {"PE0191": 2, "PE0193": 1}"#),
            "{}",
            render(&r)
        );
        let s = summary(&f);
        assert!(s.contains(r#"refusals {"PE0191": 2, "PE0193": 1}"#), "{s}");
        assert!(s.contains("4 objects"), "{s}");
        f.census = None;
        assert!(summary(&f).contains("SKIPPED"));
    }

    #[test]
    fn an_object_whose_words_the_dump_lacks_is_not_compared() {
        let (mut f, t) = world();
        f.words.insert(HEAP + 0x70, None);
        let r = census(&f, &t);
        assert_eq!(r.recall["stack"].not_captured, 1);
        assert_eq!(r.recall["stack"].compared(), 0);
    }

    #[test]
    fn the_injection_is_reported() {
        let (f, t) = world();
        let mut g = f.clone();
        assert!(drop_matched_object(&mut g, &t).is_some());
        assert_eq!(census(&f, &t).found(), census(&g, &t).found() + 1);
        let mut none = f.clone();
        none.census = None;
        assert!(drop_matched_object(&mut none, &t).is_none());
    }

    #[test]
    fn the_reach_ablation_moves_only_the_observed_candidate_split() {
        let (mut f, t) = world();
        // world(): proven, observed, candidate (each `object.heap` plus
        // `object.reach`), and a stale candidate.
        let r = census(&f, &t);
        assert_eq!(r.reach_tier_moves["proven->proven"], 1);
        assert_eq!(r.reach_tier_moves["observed->candidate"], 1);
        assert_eq!(r.reach_tier_moves["candidate->candidate"], 2);
        let ablated: usize = r.precision_no_reach.values().map(|p| p.right).sum();
        let kept: usize = r.precision.values().map(|p| p.right).sum();
        assert_eq!(ablated, kept, "the ablation moves labels, never verdicts");
        let live_candidate = ("live".to_string(), "candidate".to_string());
        assert_eq!(r.precision_no_reach[&live_candidate].right, 2);
        assert!(render(&r).contains("ablation without reach: tier moves"));
        assert!(summary(&f).contains("\"observed->candidate\": 1"));
        // Two proofs that are not reach keep an object observed; an
        // unbounded stack object is a candidate whatever it holds.
        let c = f.census.as_mut().unwrap();
        c.objects[1].proofs = vec![
            "object.heap".into(),
            "object.mi".into(),
            "object.reach.stack".into(),
        ];
        assert_eq!(tier_without_reach(&c.objects[1]), "observed");
        c.objects[1].proofs.push("object.stack.unbounded".into());
        assert_eq!(tier_without_reach(&c.objects[1]), "candidate");
    }
}
