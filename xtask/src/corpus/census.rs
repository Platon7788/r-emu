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
//! Every report is judged on its **state and its class** (task K2, stage
//! RED: the comparator is strict):
//!
//! - at a truth object's start, the state must be the truth's and the class
//!   the truth's class, named `exact`, or a class of its destructor chain,
//!   named `at_least`;
//! - inside a freed record, the only right state is `stale`, named
//!   `at_least` (a destructor chain rewrites the vptr, so a stale object is
//!   never `exact`), with the class the stale vptr names (the word the dump
//!   holds at the report's start, mapped through the truth's vftables). A
//!   `live` there is the error the method forbids, whatever the block's
//!   state;
//! - at a decoy, every report is wrong.
//!
//! What a wrong report costs depends on its tier (ruling R8, the method's
//! tier policy): at `proven` (100%) and `observed` (99.5%, state and class)
//! it fails the run, and so does a freed object reported live or a decoy
//! reported at either; at `candidate` it is counted and listed by address
//! (`candidate wrong: N`), with the tier distribution printed per cell.
//!
//! Two cases are set apart by name rather than judged, and nothing else is:
//!
//! - **a freed record reused by a live object**: the witness freed an object
//!   and a later allocation of the same size got the same slot, so the truth
//!   lists the address both as freed and as the start of a live object (of
//!   any class). The live record is the dump's state; the freed one is
//!   superseded and left out of the stale accounting and of "freed reported
//!   live" (`Stale::reused`);
//!
//! **The lifecycle is judged apart from the identity** (task K2 fix round
//! G5, ruling R2; it replaced G3/G4's excusal of an unknown lifecycle by a
//! refusal naming the thread). The identity above is the object's state in
//! memory (`live`, `stale`, `embedded`, `array_element`): a truth object a
//! thread is constructing is `live` there. Its lifecycle, at each truth
//! object's start:
//!
//! - **`live` on a `complete` basis is held to 100%**: one for an object the
//!   truth has in construction or destruction is a violation, whatever the
//!   identity's tier; and `live` on an incomplete basis is a violation
//!   wherever it is (rdex must never say it);
//! - `in_construction` / `in_destruction` are hypotheses (ruling L1): their
//!   precision is counted, per basis, never a failure;
//! - `unknown` is counted, by each reason the census gave;
//! - and **a floor**: a full-memory dump in which no object at all is `live`
//!   on a complete basis fails ([`LIFECYCLE_FLOOR`]) — a census that never
//!   certifies would meet the 100% bar by saying nothing.
//!
//! The census's own refusals (`crefusal`, `PE0190`..`PE0197`) are counted
//! by code. Only `PE0190`..`PE0194` can explain finding nothing
//! ([`CENSUS_REFUSALS`]): `PE0195` names code the census could not read,
//! `PE0196` the objects its two copy-versus-instance rules withheld and
//! `PE0197` the lifecycles it left undecided or its certificates' reasons,
//! and none excuses an empty census.
//!
//! **Recall has a floor** (fix round G3, I6): on a full-memory dump every
//! location's truth objects compared must all be found
//! ([`RECALL_TOLERANCE`] = 0 missed, set from the measured GREEN figures,
//! 58/58 per leg), so a census that loses an object fails the run instead of
//! moving a count. And **every report whose vftable lies in the witness's
//! module is judged**, its class named by the truth or not: one at no truth
//! object is wrong.
//!
//! Counts, and for the witness only, the addresses of the wrong and missed
//! reports (`wrong_at`, `missed_at`): a witness's addresses are the test's
//! own, never a real process's. [`summary`], the line of a dump with no
//! truth, stays counts only.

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
    /// Reported live at the observed or proven tier: the error the method
    /// forbids.
    pub as_live: usize,
    /// Reported live at the candidate tier: counted and listed, not a
    /// failure (ruling R8).
    pub as_live_candidate: usize,
    /// Reported in another state (by name).
    pub as_other: BTreeMap<String, usize>,
    /// Not reported, or only as an unverified word.
    pub missed: usize,
}

/// The lifecycles of one dump's census against its truth (task K2 fix
/// round G5, ruling R2).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct LifecycleJudged {
    /// Census objects of the truth's width `live` on a complete basis,
    /// anywhere: what the floor reads.
    pub live_complete_any: usize,
    /// At truth objects' starts, `live` on a complete basis: judged, and
    /// right (the truth has the object neither in construction nor in
    /// destruction). Held to 100%.
    pub live_judged: usize,
    pub live_right: usize,
    /// `live` on an incomplete basis, anywhere: forbidden.
    pub live_incomplete: usize,
    /// `in_construction` / `in_destruction`, by `<state>:<basis>`, at truth
    /// objects' starts: `(right, judged)`.
    pub phase: BTreeMap<String, (usize, usize)>,
    /// `unknown` at truth objects' starts.
    pub unknown: usize,
    /// Census objects of the truth's width, any where, not `live` on a
    /// complete basis, by each reason they carry (one object under each).
    pub reasons: BTreeMap<String, usize>,
    /// The truth's objects in construction or destruction that were found,
    /// by `<truth state> -> <census lifecycle>`.
    pub mid_truth: BTreeMap<String, usize>,
    /// Each `live` the 100% bar refuses: its address and why.
    pub wrong_at: Vec<String>,
    /// The `cundecided` lines: the objects the census listed as undecided.
    pub undecided_listed: usize,
    /// Fix round G5b: how each thread world's StackBase was established
    /// (`cstackbase`), by source or failure.
    pub stack_bases: BTreeMap<String, u64>,
    /// Fix round G5b: the census's `TypesClosed` condition — `None` when
    /// the type recovery is proven complete, else its reasons.
    pub types_open: Option<Vec<String>>,
}

impl LifecycleJudged {
    /// Whether the dump gives some thread world a StackBase source
    /// independent of the TEB (a reservation, a descriptor, or one that
    /// disagrees). Without one no certificate is possible by the ruling, so
    /// the floor does not apply: such a dump is said, not failed. Facts
    /// written before fix round G5b carry no `cstackbase` line: the floor
    /// applies.
    pub(crate) fn has_stack_base_source(&self) -> bool {
        self.stack_bases.is_empty()
            || ["reservation", "descriptor", "disagrees"]
                .iter()
                .any(|k| self.stack_bases.get(*k).is_some_and(|&n| n > 0))
    }
}

impl LifecycleJudged {
    /// `live` on a complete basis that the truth refutes.
    pub(crate) fn live_wrong(&self) -> usize {
        self.live_judged - self.live_right
    }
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
    /// Census objects of a class the truth names as the toolchain's
    /// (`type_info`), by class: set apart by name, never judged (fix round
    /// G3) — only a live global candidate at a type descriptor the module's
    /// COLs name (fix round G4, I-4).
    pub foreign: BTreeMap<String, usize>,
    /// The starts set apart as the toolchain's.
    pub foreign_at: BTreeSet<u64>,
    /// The truth names no toolchain class (a truth written before fix round
    /// G3): the descriptor count is not checked.
    pub t_foreign_empty: bool,
    /// The distinct type descriptors the witness module's COLs name, as the
    /// census lists them: on a full-memory dump each must be set apart
    /// exactly once.
    pub descriptors: usize,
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
    /// Census objects (any state) at a decoy's address, at the observed or
    /// proven tier: a failure.
    pub decoys_as_objects: usize,
    /// The same at the candidate tier: counted and listed (ruling R8).
    pub decoys_as_candidates: usize,
    /// Each wrong report at the candidate tier: its address and why (the
    /// witness's addresses only).
    pub candidate_wrong_at: Vec<String>,
    /// Of the truth objects found, how many were reported at each tier.
    pub found_by_tier: BTreeMap<String, usize>,
    /// A `PE0190` names the witness's own executable: its classes were not
    /// recovered.
    pub witness_types_refused: bool,
    /// Each wrong report: its address, what the census said and why it is
    /// wrong (the witness's addresses only).
    pub wrong_at: Vec<String>,
    /// Each truth object compared and not found: its address, class,
    /// storage and state.
    pub missed_at: Vec<String>,
    /// The lifecycles, judged apart from the identity (fix round G5).
    pub lifecycle: LifecycleJudged,
    /// The starts of the reports judged right at a truth object's start,
    /// with their tiers: what the flip injections change.
    pub right_at: Vec<(u64, String)>,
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
    #[cfg(test)]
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

    /// Wrong reports, of state or class, at every tier.
    pub(crate) fn wrong_total(&self) -> usize {
        self.precision.values().map(|p| p.wrong).sum()
    }

    /// Whether the census refused part of this dump by a code that can
    /// explain finding nothing (`PE0190`..`PE0194`).
    fn refused_any(&self) -> bool {
        CENSUS_REFUSALS
            .iter()
            .any(|code| self.refusals.contains_key(*code))
    }

    /// The method's requirements this dump's census breaks, by name
    /// (task K2, ruling R8: the tier policy):
    /// - a wrong report at the proven tier (it must be 100% right);
    /// - a wrong state or class at the observed tier, and the observed
    ///   tier's precision (state and class) below 99.5%;
    /// - a freed object reported live at the observed or proven tier;
    /// - a decoy reported as an object at the observed or proven tier;
    /// - a `live` lifecycle on a complete basis the truth refutes, and a
    ///   `live` lifecycle on an incomplete basis (fix round G5);
    /// - in a full-memory dump, no object `live` on a complete basis
    ///   ([`LIFECYCLE_FLOOR`]);
    /// - in a full-memory dump, any location whose compared truth objects
    ///   are not all found (more than [`RECALL_TOLERANCE`] missed);
    /// - none of the compared truth objects found, unless a census refusal
    ///   (`PE0190`..`PE0194`; `PE0195` and `PE0196` do not) says why;
    /// - in a full-memory dump (`full_memory`), a `PE0190` naming the
    ///   witness's own executable.
    ///
    /// The candidate tier has no threshold: its wrong reports (a freed
    /// object or a decoy among them) are counted and listed by address in
    /// [`render`], never a failure.
    pub(crate) fn violations(&self, full_memory: bool) -> Vec<String> {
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
        let observed = self.tier_precision("observed");
        if observed.wrong > 0 {
            let at: BTreeMap<&String, &usize> = self
                .wrong
                .iter()
                .filter(|(k, _)| k.starts_with("observed "))
                .collect();
            v.push(format!(
                "{} report(s) of a wrong state or class at the observed tier: {at:?}",
                observed.wrong
            ));
        }
        if let Some(r) = observed.ratio()
            && r < OBSERVED_PRECISION_FLOOR
        {
            v.push(format!(
                "the observed tier's precision is {:.2}% ({} wrong of {}; the method requires {:.1}%)",
                r * 100.0,
                observed.wrong,
                observed.right + observed.wrong,
                OBSERVED_PRECISION_FLOOR * 100.0
            ));
        }
        if self.stale.as_live > 0 {
            v.push(format!(
                "{} freed object(s) reported live at the observed or proven tier (the method forbids it)",
                self.stale.as_live
            ));
        }
        if self.decoys_as_objects > 0 {
            v.push(format!(
                "{} decoy word(s) reported as an object at the observed or proven tier",
                self.decoys_as_objects
            ));
        }
        let life = &self.lifecycle;
        if life.live_wrong() > 0 || life.live_incomplete > 0 {
            v.push(format!(
                "{} live lifecycle(s) on a complete basis wrong of {} judged (the method requires 100%), {} live on an incomplete basis (never allowed): {:?}",
                life.live_wrong(),
                life.live_judged,
                life.live_incomplete,
                life.wrong_at
            ));
        }
        if full_memory
            && self.found() > 0
            && life.live_complete_any == 0
            && life.has_stack_base_source()
        {
            v.push(format!(
                "{LIFECYCLE_FLOOR} no object is live on a complete basis; the reasons given: {:?}",
                life.reasons
            ));
        }
        if full_memory && !self.t_foreign_empty && self.foreign_at.len() != self.descriptors {
            v.push(format!(
                "{} type descriptor(s) set apart as type_info, but the module's COLs name {}",
                self.foreign_at.len(),
                self.descriptors
            ));
        }
        if full_memory {
            for (location, rec) in &self.recall {
                let missed = rec.compared() - rec.found;
                if missed > RECALL_TOLERANCE {
                    v.push(format!(
                        "{RECALL_FLOOR} {location}: {}/{} found, {missed} missed (tolerance {RECALL_TOLERANCE})",
                        rec.found,
                        rec.compared()
                    ));
                }
            }
        }
        if self.units() > 0 && self.found() == 0 && !self.refused_any() {
            v.push(format!(
                "the census found none of the {} truth objects it could compare, and refused nothing that would say why",
                self.units()
            ));
        }
        if full_memory && self.witness_types_refused {
            v.push("a PE0190 names the witness's own executable in a full-memory dump".to_string());
        }
        v
    }
}

/// The census's refusal codes that can explain finding no object at all
/// (`PE0190`..`PE0194`). `PE0195` (code the census could not read) and
/// `PE0196` (the objects its copy-versus-instance rules withheld) are
/// counted and printed, and excuse nothing: a check that every refusal could
/// excuse is a check that cannot fail.
pub(crate) const CENSUS_REFUSALS: [&str; 5] = ["PE0190", "PE0191", "PE0192", "PE0193", "PE0194"];

/// The most addresses listed in `wrong_at` and in `missed_at`.
const MAX_LISTED: usize = 128;

/// The truth objects of one location a full-memory dump's census may miss:
/// none. Set from the measured GREEN figures (task K2 stage GREEN part 2:
/// 58/58 on every full cell of every leg, every location whole); a census
/// that loses one fails the run (fix round G3, I6).
pub(crate) const RECALL_TOLERANCE: usize = 0;

/// How a recall-floor violation begins: what the `drop-census-recall`
/// injection looks for.
pub(crate) const RECALL_FLOOR: &str = "recall below its floor:";

/// The method's floor on the observed tier's precision (state and class)
/// on the witness (ruling R8). The proven tier's is 100%; the candidate
/// tier has none.
pub(crate) const OBSERVED_PRECISION_FLOOR: f64 = 0.995;

/// How a lifecycle-floor violation begins: what the `strip-thread-list`
/// and `zero-thread-context` injections look for (fix round G5).
pub(crate) const LIFECYCLE_FLOOR: &str = "lifecycle certificate below its floor:";

/// The identity rdex should report for a truth object: its state in memory
/// (fix round G5, ruling R2 — one a thread is constructing is `live` there;
/// its lifecycle is [`expected_lifecycle`]).
pub(crate) fn expected_state(o: &LiveObject) -> &'static str {
    match o.storage.as_str() {
        "embedded" => "embedded",
        "array" => "array_element",
        _ => "live",
    }
}

/// The lifecycle the truth gives an object: `in_construction`,
/// `in_destruction` or `live`.
pub(crate) fn expected_lifecycle(o: &LiveObject) -> &'static str {
    match o.state.as_str() {
        "in_construction" => "in_construction",
        "in_destruction" => "in_destruction",
        _ => "live",
    }
}

/// `o`'s tier with its `object.reach.*` proofs removed, by rdex's own rule
/// (`tier_of` in `rdex/src/objects/mod.rs`). The proven rule reads MI
/// consistency, the vfptr count, a context proof and an unbounded stack,
/// never a reach proof (nor, since fix round G5, the lifecycle), so a
/// proven object stays proven; otherwise an unbounded stack object is a
/// candidate, two proofs or more are observed, and one is a candidate.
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
}

impl Precision {
    fn count(&mut self, outcome: &Outcome) {
        self.reported += 1;
        match outcome {
            Outcome::Right => self.right += 1,
            Outcome::Wrong(_) => self.wrong += 1,
            Outcome::Unjudged => self.unjudged += 1,
        }
    }
}

/// The lifecycle of `o`, reported at `truth`'s start, against the truth's
/// (fix round G5): `live` on a complete basis must be right; the phases are
/// counted per basis; `unknown` is counted.
fn judge_lifecycle(j: &mut LifecycleJudged, o: &CensusObject, truth: &LiveObject) {
    let want = expected_lifecycle(truth);
    let Some(life) = &o.lifecycle else {
        if want != "live" {
            *j.mid_truth
                .entry(format!("{want} -> (no lifecycle: {})", o.state))
                .or_default() += 1;
        }
        return;
    };
    if want != "live" {
        let basis = if life.complete {
            "complete"
        } else {
            "incomplete"
        };
        *j.mid_truth
            .entry(format!("{want} -> {}:{basis}", life.state))
            .or_default() += 1;
    }
    match life.state.as_str() {
        "live" if life.complete => {
            j.live_judged += 1;
            if want == "live" {
                j.live_right += 1;
            } else if j.wrong_at.len() < MAX_LISTED {
                j.wrong_at.push(format!(
                    "{:#x} live:complete ({}) for a {want} {} (thread {})",
                    o.start, o.tier, truth.class, truth.thread
                ));
            }
        }
        "in_construction" | "in_destruction" => {
            let basis = if life.complete {
                "complete"
            } else {
                "incomplete"
            };
            let e = j
                .phase
                .entry(format!("{}:{basis}", life.state))
                .or_default();
            e.1 += 1;
            if life.state == want {
                e.0 += 1;
            }
        }
        "unknown" => j.unknown += 1,
        _ => {}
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
    r.lifecycle.undecided_listed = c.undecided.len();
    r.lifecycle.stack_bases = c.stack_bases.clone();
    r.lifecycle.types_open = c.types_open.clone();
    r.t_foreign_empty = t.foreign.is_empty();
    // The witness's own executable, by file name: the subject of a PE0190
    // is the module's path.
    let file_name = |path: &str| -> String {
        path.rsplit(['\\', '/'])
            .next()
            .unwrap_or(path)
            .to_ascii_lowercase()
    };
    if let Some(image) = t.modules.iter().find(|m| m.base == t.image_base) {
        let own = file_name(&image.path);
        r.witness_types_refused = c
            .refusals
            .iter()
            .any(|(code, subject)| code == "PE0190" && file_name(subject) == own);
    }
    let live_at: BTreeMap<u64, &LiveObject> = t.objects.iter().map(|o| (o.address, o)).collect();
    // The type descriptors the witness module's COLs name (fix round G4).
    let module_range = t
        .modules
        .iter()
        .find(|m| m.base == t.image_base)
        .map_or((t.image_base, t.image_base), |m| (m.base, m.base + m.size));
    let descriptors: BTreeSet<u64> = c
        .type_descriptors
        .iter()
        .filter(|&&(w, va)| w == width && module_range.0 <= va && va < module_range.1)
        .map(|&(_, va)| va)
        .collect();
    r.descriptors = descriptors.len();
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
            if r.missed_at.len() < MAX_LISTED {
                r.missed_at.push(format!(
                    "{:#x} {} {} {} (reach {})",
                    o.address, o.class, o.storage, o.state, o.reach
                ));
            }
            continue;
        };
        rec.found += 1;
        *r.found_by_tier.entry(found.tier.clone()).or_default() += 1;
        let want = expected_state(o);
        if found.state == want {
            rec.state_right += 1;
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
    // The word at an address, as the dump holds it: probed for the truth's
    // own addresses, or one of the census's candidate words.
    let candidate_words: BTreeMap<u64, u64> = c
        .words
        .iter()
        .filter(|(w, _, _)| *w == width)
        .map(|&(_, address, value)| (address, value))
        .collect();
    let word_at = |a: u64| {
        f.words
            .get(&a)
            .copied()
            .flatten()
            .or_else(|| candidate_words.get(&a).copied())
    };
    // The class named by `o`, judged against a truth class: `exact` must be
    // the class itself, anything else a class of its destructor chain.
    let class_judged = |o: &CensusObject, truth_class: &str| -> Option<String> {
        let name = class_name(o.class_vftable);
        let right = match (name, o.exactness.as_str()) {
            (Some(n), "exact") => n == truth_class,
            (Some(n), _) => {
                n == truth_class
                    || chain_of
                        .get(truth_class)
                        .is_some_and(|chain| chain.contains(n))
            }
            (None, _) => false,
        };
        (!right).then(|| {
            format!(
                "class {} {} for a {truth_class}",
                name.unwrap_or("(not the witness's)"),
                o.exactness
            )
        })
    };
    for o in c
        .objects
        .iter()
        .filter(|o| o.width == width && o.state != "unverified")
    {
        let ablated = tier_without_reach(o);
        // The lifecycle, wherever the object is (fix round G5): what the
        // floor and the never-on-an-incomplete-basis rule read.
        if let Some(life) = &o.lifecycle {
            if life.live_complete() {
                r.lifecycle.live_complete_any += 1;
            } else {
                for reason in &life.reasons {
                    *r.lifecycle.reasons.entry(reason.clone()).or_default() += 1;
                }
                if life.state == "live" {
                    r.lifecycle.live_incomplete += 1;
                    if r.lifecycle.wrong_at.len() < MAX_LISTED {
                        r.lifecycle.wrong_at.push(format!(
                            "{:#x} live on an incomplete basis ({})",
                            o.start,
                            life.reasons.join("+")
                        ));
                    }
                }
            }
        }
        *r.reach_tier_moves
            .entry(format!("{}->{ablated}", o.tier))
            .or_default() += 1;
        let at_truth = live_at.get(&o.start);
        // A class the truth never named is not the witness's. The module
        // also holds the compiler's own classes; judging those as the
        // witness's objects invents failures the truth cannot refute. At a
        // truth object's start, though, any class is judged.
        // Fix round G3, narrowed in G4 (I-4): a report of a class the truth
        // names as the toolchain's (`type_info`) is set apart only where it
        // is a type descriptor — a live global candidate in the witness's
        // image, at an address some complete object locator of the module
        // names. Any other report of that class is judged.
        if at_truth.is_none()
            && let Some((class, _)) = t
                .foreign
                .iter()
                .find(|(_, va)| o.class_vftable == Some(*va))
            && o.location == "global"
            && o.state == "live"
            && o.tier == "candidate"
            && in_module(o.start)
            && descriptors.contains(&o.start)
        {
            *r.foreign.entry(class.clone()).or_default() += 1;
            r.foreign_at.insert(o.start);
            continue;
        }
        // Fix round G3 (I6): any other class whose vftable lies in the
        // witness's module is the witness's, named by the truth or not, and
        // judged.
        if at_truth.is_none()
            && !o
                .class_vftable
                .is_some_and(|va| class_of.contains_key(&va) || in_module(va))
        {
            r.outside += 1;
            continue;
        }
        let mut truth_said = String::new();
        let outcome = if let Some(truth) = at_truth {
            let want = expected_state(truth);
            truth_said = format!("{want} {} ({})", truth.class, truth.storage);
            judge_lifecycle(&mut r.lifecycle, o, truth);
            if o.state != want {
                Outcome::Wrong(format!("{} for a {want} object", o.state))
            } else if let Some(why) = class_judged(o, &truth.class) {
                Outcome::Wrong(why)
            } else {
                r.right_at.push((o.start, o.tier.clone()));
                Outcome::Right
            }
        } else if decoys.contains(&o.start) {
            if o.tier == "candidate" {
                r.decoys_as_candidates += 1;
            } else {
                r.decoys_as_objects += 1;
            }
            truth_said = "a decoy".to_string();
            Outcome::Wrong(format!("{} for a decoy", o.state))
        } else if freed_at(o.start) {
            let stale_class = word_at(o.start).and_then(|w| class_of.get(&w).copied());
            truth_said = format!(
                "freed, its stale vptr naming {}",
                stale_class.unwrap_or("no class of the witness")
            );
            if o.state != "stale" {
                Outcome::Wrong(format!("{} for a freed object", o.state))
            } else if o.exactness == "exact" {
                Outcome::Wrong("stale exact for a freed object".to_string())
            } else {
                match (class_name(o.class_vftable), stale_class) {
                    (Some(named), Some(stale)) if named != stale => Outcome::Wrong(
                        "stale with a class other than the one its stale vptr names".to_string(),
                    ),
                    _ => Outcome::Right,
                }
            }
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
            let line = format!(
                "{:#x} {}/{} {} {}: {why}; truth: {}",
                o.start,
                o.state,
                o.tier,
                class_name(o.class_vftable).unwrap_or("(not the witness's)"),
                o.exactness,
                if truth_said.is_empty() {
                    "nothing here"
                } else {
                    truth_said.as_str()
                }
            );
            if o.tier == "candidate" {
                if r.candidate_wrong_at.len() < MAX_LISTED {
                    r.candidate_wrong_at.push(line);
                }
            } else if r.wrong_at.len() < MAX_LISTED {
                r.wrong_at.push(line);
            }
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
        // The witness's reports inside the record, but not one at a truth
        // object's start (it supersedes the record there) or at a decoy
        // (judged as one).
        let here: Vec<&&CensusObject> = objects
            .range(fr.address..end)
            .filter(|(start, o)| {
                !live_at.contains_key(start)
                    && !decoys.contains(start)
                    && o.class_vftable.is_some_and(|va| class_of.contains_key(&va))
            })
            .map(|(_, o)| o)
            .collect();
        // A live report here is the forbidden one, whatever the block's
        // state: a later allocation of the program's that reused the memory
        // is not an object of the witness's classes.
        if here
            .iter()
            .any(|o| o.state == "live" && o.tier != "candidate")
        {
            r.stale.as_live += 1;
        } else if here.iter().any(|o| o.state == "live") {
            r.stale.as_live_candidate += 1;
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
        "status {}, {} candidate words, {} unverified, {} objects outside the witness's module, the toolchain's set apart {:?}, refusals {:?}",
        r.status, r.candidates, r.unverified, r.outside, r.foreign, r.refusals
    );
    for (location, rec) in &r.recall {
        let _ = write!(
            s,
            "\n       recall {location}: {}/{} found ({}; {} not captured), state right {}, class exact {} at-least {} wrong {}",
            rec.found,
            rec.compared(),
            pct(rec.found, rec.compared()),
            rec.not_captured,
            rec.state_right,
            rec.class_exact,
            rec.class_at_least,
            rec.class_wrong
        );
    }
    for ((state, tier), p) in &r.precision {
        let _ = write!(
            s,
            "\n       precision {state}/{tier}: {} right of {} judged ({}), {} unjudged",
            p.right,
            p.right + p.wrong,
            pct(p.right, p.right + p.wrong),
            p.unjudged
        );
    }
    // The tier distribution of the witness's classes, and each tier's
    // precision: a census that pushes everything into candidate shows here.
    let _ = write!(s, "\n       tiers:");
    for tier in ["proven", "observed", "candidate"] {
        let p = r.tier_precision(tier);
        let _ = write!(
            s,
            " {tier} {} reported, {} right of {} judged ({}), {} truth objects found;",
            p.reported,
            p.right,
            p.right + p.wrong,
            pct(p.right, p.right + p.wrong),
            r.found_by_tier.get(tier).copied().unwrap_or(0)
        );
    }
    if !r.wrong.is_empty() {
        let _ = write!(s, "\n       wrong: {:?}", r.wrong);
    }
    if r.decoys_as_objects + r.decoys_as_candidates > 0 || r.witness_types_refused {
        let _ = write!(
            s,
            "\n       decoys reported as objects {} (observed or proven), {} (candidate), the witness's types refused (PE0190) {}",
            r.decoys_as_objects, r.decoys_as_candidates, r.witness_types_refused
        );
    }
    for line in &r.wrong_at {
        let _ = write!(s, "\n       WRONG {line}");
    }
    let _ = write!(
        s,
        "\n       candidate wrong: {}",
        r.tier_precision("candidate").wrong
    );
    for line in &r.candidate_wrong_at {
        let _ = write!(s, "\n       CANDIDATE WRONG {line}");
    }
    for line in &r.missed_at {
        let _ = write!(s, "\n       MISSED {line}");
    }
    let life = &r.lifecycle;
    let _ = write!(
        s,
        "\n       lifecycle: live:complete {} right of {} judged ({}), {} anywhere, {} live on an incomplete basis; phases (right, judged) {:?}; unknown {} at truth objects; reasons {:?}; the truth's mid-lifecycle objects {:?}; undecided listed {}",
        life.live_right,
        life.live_judged,
        pct(life.live_right, life.live_judged),
        life.live_complete_any,
        life.live_incomplete,
        life.phase,
        life.unknown,
        life.reasons,
        life.mid_truth,
        life.undecided_listed
    );
    let _ = write!(
        s,
        "\n       types: {}; stack bases {:?}{}",
        match &life.types_open {
            None => "closed".to_string(),
            Some(r) => format!("open {}", r.join("+")),
        },
        life.stack_bases,
        if life.has_stack_base_source() {
            ""
        } else {
            " (no world has a StackBase source but its TEB: the lifecycle floor does not apply)"
        }
    );
    for line in &life.wrong_at {
        let _ = write!(s, "\n       LIFECYCLE WRONG {line}");
    }
    let _ = write!(
        s,
        "\n       stale: {} freed ({} reused by a live object, {} not captured): {} stale, {} LIVE (observed or proven), {} live (candidate), other {:?}, {} missed",
        r.stale.freed,
        r.stale.reused,
        r.stale.not_captured,
        r.stale.as_stale,
        r.stale.as_live,
        r.stale.as_live_candidate,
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
       ablated precision {state}/{tier}: {} right of {} judged ({}), {} unjudged",
            p.right,
            p.right + p.wrong,
            pct(p.right, p.right + p.wrong),
            p.unjudged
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
    // Fix round G5: the lifecycles by `<state>:<basis>`, and the reasons.
    let mut lifecycles: BTreeMap<String, usize> = BTreeMap::new();
    let mut reasons: BTreeMap<&str, usize> = BTreeMap::new();
    for l in c.objects.iter().filter_map(|o| o.lifecycle.as_ref()) {
        let basis = if l.complete { "complete" } else { "incomplete" };
        *lifecycles
            .entry(format!("{}:{basis}", l.state))
            .or_default() += 1;
        for r in &l.reasons {
            *reasons.entry(r.as_str()).or_default() += 1;
        }
    }
    let mut moves: BTreeMap<String, usize> = BTreeMap::new();
    for o in &c.objects {
        *moves
            .entry(format!("{}->{}", o.tier, tier_without_reach(o)))
            .or_default() += 1;
    }
    format!(
        "status {}, {} candidate words, {} unverified, {} objects (state, tier) {states:?}, lifecycles {lifecycles:?} reasons {reasons:?}, refusals {refusals:?}; ablation without reach: tier moves {moves:?}",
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

/// The injection that plants a `type_info` decoy (fix round G4, I-4): a
/// census report of the toolchain's class on the heap, at a busy block's
/// start no truth object holds, observed. The narrowed rule must judge it,
/// and it is wrong.
pub(crate) fn plant_type_info_decoy(f: &mut Facts, t: &Truth) -> Option<String> {
    let width = truth_width(t);
    let (_, value) = t.foreign.first()?;
    let taken: BTreeSet<u64> = t.objects.iter().map(|o| o.address).collect();
    let at = f
        .blocks
        .iter()
        .filter(|b| b.width == width && b.state == "busy")
        .filter_map(|b| b.user)
        .find(|u| !taken.contains(u))?;
    let census = f.census.as_mut()?;
    census.objects.push(CensusObject {
        width,
        start: at,
        state: "live".into(),
        tier: "observed".into(),
        location: "heap".into(),
        class_vftable: Some(*value),
        exactness: "exact".into(),
        proofs: vec!["object.heap".into(), "object.mi".into()],
        lifecycle: None,
    });
    Some(format!("planted a type_info report on the heap at {at:#x}"))
}

/// A census object of the truth's width judged right at a truth object's
/// start, and that truth object: what the flip injections change.
fn right_matched<'a>(
    f: &'a mut Facts,
    t: &'a Truth,
) -> Option<(&'a mut CensusObject, &'a LiveObject)> {
    let width = truth_width(t);
    // A report above the candidate tier first: its flip is a violation, not
    // only a count.
    let right = census(f, t).right_at;
    let start = right
        .iter()
        .find(|(_, tier)| tier != "candidate")
        .or_else(|| right.first())
        .map(|&(start, _)| start)?;
    let truth = t.objects.iter().find(|o| o.address == start)?;
    let o = f
        .census
        .as_mut()?
        .objects
        .iter_mut()
        .find(|o| o.width == width && o.start == start && o.state != "unverified")?;
    Some((o, truth))
}

/// The injection that flips a state: one census object judged right is
/// given a state no truth object has (`stale`, at a live object's start).
pub(crate) fn flip_matched_state(f: &mut Facts, t: &Truth) -> Option<String> {
    let (o, truth) = right_matched(f, t)?;
    let was = std::mem::replace(&mut o.state, "stale".to_string());
    Some(format!(
        "flipped one census object judged right from {was} to stale (the truth: {})",
        expected_state(truth)
    ))
}

/// The injection that flips a class: one census object judged right is
/// given another of the witness's classes, named exact.
pub(crate) fn flip_matched_class(f: &mut Facts, t: &Truth) -> Option<String> {
    let (o, truth) = right_matched(f, t)?;
    let other = t.vftables.iter().find(|v| v.class != truth.class)?;
    o.class_vftable = Some(other.value);
    o.exactness = "exact".to_string();
    Some(format!(
        "gave one census object judged right the class {} exact (the truth: {})",
        other.class, truth.class
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::corpus::dumpfacts::{BlockFact, CensusFacts, CensusLifecycle};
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
            thread: 0,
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
            lifecycle: (state != "stale").then(|| CensusLifecycle {
                state: "live".into(),
                complete: true,
                reasons: vec![],
            }),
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
            foreign: vec![],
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
            undecided: vec![],
            type_descriptors: vec![],
            types_open: None,
            stack_bases: BTreeMap::from([("descriptor".to_string(), 1)]),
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
        assert!(r.violations(true).is_empty(), "{:?}", r.violations(true));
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
            r.violations(true).iter().any(|s| s.contains("found none")),
            "{:?}",
            r.violations(true)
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
        // The decoy and the wrong class are at the candidate tier: counted
        // and listed, not failures (ruling R8).
        assert_eq!(r.decoys_as_candidates, 1);
        assert_eq!(r.decoys_as_objects, 0);
        assert_eq!(r.candidate_wrong_at.len(), 2, "{:?}", r.candidate_wrong_at);
        let v = r.violations(true);
        assert!(v.iter().any(|s| s.contains("proven tier")), "{v:?}");
        assert!(v.iter().any(|s| s.contains("reported live")), "{v:?}");
        assert!(!v.iter().any(|s| s.contains("decoy")), "{v:?}");
        let text = render(&r);
        assert!(text.contains("candidate wrong: 2"), "{text}");
        assert!(text.contains("CANDIDATE WRONG"), "{text}");
        assert!(text.contains("tiers: proven"), "{text}");
    }

    /// Ruling R8: a wrong state at the observed tier fails the run, and the
    /// observed tier's precision is printed against its 99.5% floor.
    #[test]
    fn a_wrong_report_at_the_observed_tier_is_a_violation() {
        let (mut f, t) = world();
        let c = f.census.as_mut().unwrap();
        c.objects[1].state = "embedded".into();
        let r = census(&f, &t);
        assert_eq!(r.wrong["observed embedded for a live object"], 1);
        let v = r.violations(true);
        assert!(
            v.iter().any(|s| s.contains("at the observed tier")),
            "{v:?}"
        );
        assert!(
            v.iter().any(|s| s.contains("observed tier's precision")),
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
        const SQUARE: u64 = IMAGE + 0x1200;
        let mut square = object(HEAP + 0x100, "heap", "live");
        square.class = "Square".into();
        square.vfptrs[0].value = SQUARE;
        t.objects.push(square);
        f.words.insert(HEAP + 0x100, Some(SQUARE));
        let c = f.census.as_mut().unwrap();
        c.objects[3] = cobject(HEAP + 0x100, "live", "proven", SQUARE, "exact");
        let r = census(&f, &t);
        assert_eq!(r.stale.freed, 1);
        assert_eq!(r.stale.reused, 1);
        assert_eq!(r.stale.as_live, 0);
        assert_eq!(r.stale.as_stale + r.stale.missed, 0);
        assert!(r.wrong.is_empty(), "{:?}", r.wrong);
        assert_eq!(r.recall["heap"].found, 3);
        assert!(r.violations(true).is_empty(), "{:?}", r.violations(true));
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
            r.violations(true)
                .iter()
                .any(|s| s.contains("reported live")),
            "{:?}",
            r.violations(true)
        );
    }

    fn life(state: &str, complete: bool, reasons: &[&str]) -> Option<CensusLifecycle> {
        Some(CensusLifecycle {
            state: state.into(),
            complete,
            reasons: reasons.iter().map(|r| r.to_string()).collect(),
        })
    }

    /// Fix round G5, ruling R2: the identity is judged as before (an object
    /// a thread is constructing is `live` in memory) and the lifecycle
    /// apart: a phase is a counted hypothesis, `unknown` is counted by
    /// reason, and neither moves the identity's tier or verdict.
    #[test]
    fn the_lifecycle_is_judged_apart_from_the_identity() {
        let (mut f, mut t) = world();
        t.objects[0].state = "in_construction".into();
        t.objects[1].state = "in_destruction".into();
        let c = f.census.as_mut().unwrap();
        c.objects[0].lifecycle = life("in_construction", true, &[]);
        c.objects[1].lifecycle = life("unknown", false, &["running", "stack_gap"]);
        let r = census(&f, &t);
        assert_eq!(r.recall["heap"].state_right, 2);
        assert!(r.wrong.is_empty(), "{:?}", r.wrong);
        assert_eq!(r.state_precision("live").right, 3);
        let l = &r.lifecycle;
        assert_eq!(l.phase["in_construction:complete"], (1, 1));
        assert_eq!(l.unknown, 1);
        assert_eq!(l.reasons["running"], 1);
        assert_eq!(l.reasons["stack_gap"], 1);
        assert_eq!(
            (l.live_right, l.live_judged, l.live_complete_any),
            (1, 1, 1)
        );
        assert_eq!(l.mid_truth["in_destruction -> unknown:incomplete"], 1);
        assert!(r.violations(true).is_empty(), "{:?}", r.violations(true));
        // A phase the truth refutes is counted, not a violation.
        let c = f.census.as_mut().unwrap();
        c.objects[0].lifecycle = life("in_destruction", false, &["running"]);
        let r = census(&f, &t);
        assert_eq!(r.lifecycle.phase["in_destruction:incomplete"], (0, 1));
        assert!(r.violations(true).is_empty(), "{:?}", r.violations(true));
        let text = render(&r);
        assert!(
            text.contains("lifecycle: live:complete 1 right of 1 judged"),
            "{text}"
        );
    }

    /// Fix round G5: `live` on a complete basis is held to 100% at every
    /// identity tier, a candidate's included; `live` on an incomplete basis
    /// is never allowed.
    #[test]
    fn a_live_lifecycle_is_held_to_the_whole_bar() {
        let (mut f, mut t) = world();
        t.objects[2].state = "in_construction".into();
        t.objects[2].thread = 7;
        // The stack object is a candidate: its live:complete still fails.
        let r = census(&f, &t);
        assert_eq!(r.lifecycle.live_wrong(), 1);
        let v = r.violations(false);
        assert!(
            v.iter()
                .any(|s| s.contains("1 live lifecycle(s) on a complete basis wrong of 3 judged")),
            "{v:?}"
        );
        assert!(render(&r).contains("LIFECYCLE WRONG"));
        // The identity is right all the same.
        assert_eq!(r.recall["stack"].state_right, 1);
        // Unknown instead: nothing to refute.
        let c = f.census.as_mut().unwrap();
        c.objects[2].lifecycle = life("unknown", false, &["own_frame"]);
        assert!(census(&f, &t).violations(true).is_empty());
        // Live on an incomplete basis: forbidden wherever it is.
        let c = f.census.as_mut().unwrap();
        c.objects[0].lifecycle = life("live", false, &["no_threads"]);
        let r = census(&f, &t);
        assert_eq!(r.lifecycle.live_incomplete, 1);
        assert!(
            r.violations(false)
                .iter()
                .any(|s| s.contains("1 live on an incomplete basis")),
            "{:?}",
            r.violations(false)
        );
    }

    /// Fix round G5: a full-memory dump whose census certifies nothing fails
    /// (the floor); another dump is counted only.
    #[test]
    fn a_census_that_certifies_nothing_fails_on_a_full_memory_dump() {
        let (mut f, t) = world();
        let c = f.census.as_mut().unwrap();
        for o in c.objects.iter_mut().filter(|o| o.state != "stale") {
            o.lifecycle = life("unknown", false, &["no_threads"]);
        }
        let r = census(&f, &t);
        assert_eq!(r.lifecycle.live_complete_any, 0);
        let v = r.violations(true);
        assert_eq!(v.len(), 1, "{v:?}");
        assert!(v[0].starts_with(LIFECYCLE_FLOOR), "{v:?}");
        assert!(v[0].contains("\"no_threads\": 3"), "{v:?}");
        assert!(r.violations(false).is_empty());
    }

    /// Fix round G5b: a dump in which no thread world has a StackBase
    /// source but its TEB cannot be certified by the ruling: the floor does
    /// not apply there, and the report says why. One source anywhere and it
    /// applies again.
    #[test]
    fn the_floor_does_not_apply_where_no_stack_base_can_be_proven() {
        let (mut f, t) = world();
        let c = f.census.as_mut().unwrap();
        for o in c.objects.iter_mut().filter(|o| o.state != "stale") {
            o.lifecycle = life("unknown", false, &["stack_base_unproven"]);
        }
        c.stack_bases = BTreeMap::from([("unproven".to_string(), 15)]);
        let r = census(&f, &t);
        assert!(r.violations(true).is_empty(), "{:?}", r.violations(true));
        assert!(render(&r).contains("the lifecycle floor does not apply"));
        let c = f.census.as_mut().unwrap();
        c.stack_bases.insert("descriptor".to_string(), 1);
        let v = census(&f, &t).violations(true);
        assert!(v.iter().any(|s| s.starts_with(LIFECYCLE_FLOOR)), "{v:?}");
    }

    /// Fix round G3, I6: on a full-memory dump a location with a truth
    /// object compared and not found fails the run (tolerance 0); on another
    /// dump it is counted and listed only.
    #[test]
    fn recall_has_a_floor_on_a_full_memory_dump() {
        let (mut f, t) = world();
        assert!(census(&f, &t).violations(true).is_empty());
        let c = f.census.as_mut().unwrap();
        c.objects.retain(|o| o.start != HEAP + 0x70);
        let r = census(&f, &t);
        assert_eq!(r.recall["stack"].found, 0);
        let v = r.violations(true);
        assert_eq!(
            v,
            vec![format!(
                "{RECALL_FLOOR} stack: 0/1 found, 1 missed (tolerance {RECALL_TOLERANCE})"
            )]
        );
        assert!(r.violations(false).is_empty(), "{:?}", r.violations(false));
        // The injection that drops a found object is what makes it fire.
        let (mut g, t) = world();
        let before = census(&g, &t)
            .violations(true)
            .iter()
            .filter(|v| v.starts_with(RECALL_FLOOR))
            .count();
        assert!(drop_matched_object(&mut g, &t).is_some());
        let after = census(&g, &t)
            .violations(true)
            .iter()
            .filter(|v| v.starts_with(RECALL_FLOOR))
            .count();
        assert_eq!((before, after), (0, 1));
    }

    /// Fix round G3, I6: a report whose vftable lies in the witness's
    /// module is judged though the truth names no class for it: at no truth
    /// object it is wrong. One outside the module is not judged.
    #[test]
    fn a_report_of_a_class_in_the_witness_module_is_judged() {
        let (mut f, t) = world();
        const UNNAMED: u64 = IMAGE + 0x3000;
        let c = f.census.as_mut().unwrap();
        c.objects
            .push(cobject(HEAP + 0x500, "live", "observed", UNNAMED, "exact"));
        c.objects.push(cobject(
            HEAP + 0x600,
            "live",
            "observed",
            0x7ff0_0000,
            "exact",
        ));
        let r = census(&f, &t);
        assert_eq!(r.outside, 1);
        assert_eq!(r.wrong["observed live at no object of the truth"], 1);
        assert!(!r.violations(true).is_empty());
        // The toolchain's class the truth names: judged on the heap (fix
        // round G4, I-4), set apart only as a live global candidate at a type
        // descriptor the module's COLs name.
        let mut t = t;
        t.foreign.push(("type_info".into(), UNNAMED));
        let r = census(&f, &t);
        assert!(r.foreign.is_empty());
        assert_eq!(r.wrong["observed live at no object of the truth"], 1);
        let td = IMAGE + 0x2000;
        let c = f.census.as_mut().unwrap();
        c.objects.retain(|o| o.start != HEAP + 0x500);
        let mut global = cobject(td, "live", "candidate", UNNAMED, "exact");
        global.location = "global".into();
        c.objects.push(global.clone());
        // Not a descriptor the COLs name: judged.
        let r = census(&f, &t);
        assert!(r.foreign.is_empty());
        assert_eq!(r.wrong["candidate live at no object of the truth"], 1);
        // Named: set apart, and the count matches the descriptors listed.
        let c = f.census.as_mut().unwrap();
        c.type_descriptors = vec![(64, td)];
        let r = census(&f, &t);
        assert_eq!(r.foreign["type_info"], 1);
        assert!(r.wrong.is_empty(), "{:?}", r.wrong);
        assert!(render(&r).contains(r#"set apart {"type_info": 1}"#));
        assert!(r.violations(true).is_empty(), "{:?}", r.violations(true));
        // A descriptor the COLs name and the census does not report.
        let c = f.census.as_mut().unwrap();
        c.type_descriptors.push((64, td + 0x40));
        let v = census(&f, &t).violations(true);
        assert!(
            v.iter().any(|s| s.contains("type descriptor(s) set apart")),
            "{v:?}"
        );
        f.census.as_mut().unwrap().type_descriptors.pop();
        // The injection: a type_info report planted on the heap is judged.
        let before = census(&f, &t).wrong_total();
        let mut g = f.clone();
        g.blocks.push(crate::corpus::dumpfacts::BlockFact {
            width: 64,
            heap: HEAP,
            address: HEAP + 0x7f0,
            user: Some(HEAP + 0x800),
            user_size: Some(0x18),
            size: 0x30,
            state: "busy".into(),
            origin: "backend".into(),
        });
        assert!(plant_type_info_decoy(&mut g, &t).is_some());
        let r = census(&g, &t);
        assert_eq!(r.wrong_total(), before + 1);
        assert!(!r.violations(true).is_empty());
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

    /// Rule 9 (task K2, stage RED): a live report inside a freed record no
    /// truth object starts at is wrong and is "freed reported live",
    /// whatever HeapWalk's flag on its block says. It used to be set apart
    /// when the block was busy.
    #[test]
    fn a_live_report_in_a_freed_record_is_wrong_on_a_busy_block_too() {
        let (mut f, t) = world();
        let b = f
            .blocks
            .iter_mut()
            .find(|b| b.user == Some(HEAP + 0x100))
            .unwrap();
        b.state = "busy".into();
        let c = f.census.as_mut().unwrap();
        c.objects[3] = cobject(HEAP + 0x100, "live", "candidate", SHAPE, "at_least");
        let r = census(&f, &t);
        assert_eq!(r.stale.as_live, 0);
        assert_eq!(r.stale.as_live_candidate, 1);
        assert!(r.stale.as_other.is_empty(), "{:?}", r.stale.as_other);
        assert_eq!(r.wrong["candidate live for a freed object"], 1);
        assert_eq!(r.state_precision("live").unjudged, 0);
        // At the candidate tier it is counted and listed (ruling R8).
        let v = r.violations(true);
        assert!(!v.iter().any(|s| s.contains("reported live")), "{v:?}");
        assert!(
            render(&r).contains(&format!(
                "CANDIDATE WRONG {:#x} live/candidate Shape at_least",
                HEAP + 0x100
            )),
            "{}",
            render(&r)
        );
        // At the observed tier it fails the run.
        let c = f.census.as_mut().unwrap();
        c.objects[3].tier = "observed".into();
        let r = census(&f, &t);
        assert_eq!(r.stale.as_live, 1);
        let v = r.violations(true);
        assert!(v.iter().any(|s| s.contains("reported live")), "{v:?}");
    }

    /// Rule 10: a stale object is never exact, and its class is the one its
    /// stale vptr names.
    #[test]
    fn a_stale_report_is_at_least_the_class_its_stale_vptr_names() {
        // world(): the freed Circle holds Shape's vftable; the census says
        // stale, at least Shape.
        let (mut f, t) = world();
        let r = census(&f, &t);
        assert_eq!(r.state_precision("stale").right, 1);
        // Exact is wrong, even with the right class.
        let c = f.census.as_mut().unwrap();
        c.objects[3].exactness = "exact".into();
        let r = census(&f, &t);
        assert_eq!(r.wrong["candidate stale exact for a freed object"], 1);
        assert!(r.violations(true).is_empty(), "candidate: counted only");
        let c = f.census.as_mut().unwrap();
        c.objects[3].tier = "observed".into();
        assert!(!census(&f, &t).violations(true).is_empty());
        let c = f.census.as_mut().unwrap();
        c.objects[3].tier = "candidate".into();
        // At least Circle, while the stale vptr names Shape: wrong.
        let c = f.census.as_mut().unwrap();
        c.objects[3].exactness = "at_least".into();
        c.objects[3].class_vftable = Some(CIRCLE);
        let r = census(&f, &t);
        assert_eq!(
            r.wrong["candidate stale with a class other than the one its stale vptr names"],
            1
        );
        assert!(
            render(&r).contains("its stale vptr naming Shape"),
            "{}",
            render(&r)
        );
    }

    /// Ruling R8: a wrong class and a decoy reported as an object are
    /// violations at the observed tier, and counted, not failed, at the
    /// candidate tier.
    #[test]
    fn a_wrong_class_and_a_decoy_object_fail_above_the_candidate_tier() {
        let (mut f, t) = world();
        let c = f.census.as_mut().unwrap();
        // The candidate stack Circle named exactly as Shape.
        c.objects[2].class_vftable = Some(SHAPE);
        let r = census(&f, &t);
        assert_eq!(r.wrong["candidate class Shape exact for a Circle"], 1);
        assert!(r.violations(true).is_empty(), "{:?}", r.violations(true));
        let c = f.census.as_mut().unwrap();
        c.objects[2].tier = "observed".into();
        let r = census(&f, &t);
        let v = r.violations(true);
        assert!(
            v.iter()
                .any(|s| s.contains("1 report(s) of a wrong state or class at the observed tier")),
            "{v:?}"
        );
        assert!(!v.iter().any(|s| s.contains("proven tier")), "{v:?}");
        // At least Shape is on a Circle's chain: right.
        let c = f.census.as_mut().unwrap();
        c.objects[2].exactness = "at_least".into();
        assert_eq!(census(&f, &t).wrong_total(), 0);
        // A stale report at the decoy: counted at candidate, a violation at
        // observed.
        let c = f.census.as_mut().unwrap();
        c.objects.push(cobject(
            HEAP + 0x200,
            "stale",
            "candidate",
            CIRCLE,
            "at_least",
        ));
        let r = census(&f, &t);
        assert_eq!(r.decoys_as_candidates, 1);
        assert!(r.violations(true).is_empty(), "{:?}", r.violations(true));
        let c = f.census.as_mut().unwrap();
        c.objects.last_mut().unwrap().tier = "observed".into();
        let r = census(&f, &t);
        assert_eq!(r.decoys_as_objects, 1);
        let v = r.violations(true);
        assert!(v.iter().any(|s| s.contains("1 decoy word(s)")), "{v:?}");
    }

    /// Rule 11: finding nothing is a violation whatever the candidate count,
    /// unless a census refusal explains it; a PE0190 naming the witness's
    /// executable is a violation in a full-memory dump only.
    #[test]
    fn finding_nothing_needs_a_refusal_and_the_witness_types_must_be_read() {
        let (mut f, t) = world();
        let c = f.census.as_mut().unwrap();
        c.objects.clear();
        c.candidates = 0;
        let r = census(&f, &t);
        assert!(
            r.violations(false).iter().any(|s| s.contains("found none")),
            "{:?}",
            r.violations(false)
        );
        let c = f.census.as_mut().unwrap();
        c.refusals = vec![("PE0190".into(), r"C:\w\W.EXE".into())];
        let r = census(&f, &t);
        assert!(r.witness_types_refused);
        let v = r.violations(false);
        assert!(v.is_empty(), "{v:?}");
        let v = r.violations(true);
        assert!(
            v.iter().any(|s| s.contains("witness's own executable")),
            "{v:?}"
        );
        // Another module's PE0190 is not the witness's. It explains finding
        // nothing on a dump that lost memory; on a full-memory dump the
        // recall floor still fails every location it emptied (fix round G3,
        // I6: a refusal of another module's types does not excuse the
        // witness's objects).
        let c = f.census.as_mut().unwrap();
        c.refusals = vec![("PE0190".into(), r"C:\Windows\System32\ntdll.dll".into())];
        let r = census(&f, &t);
        assert!(!r.witness_types_refused);
        assert!(r.violations(false).is_empty(), "{:?}", r.violations(false));
        let v = r.violations(true);
        assert_eq!(v.len(), 2, "{v:?}");
        assert!(v.iter().all(|s| s.starts_with(RECALL_FLOOR)), "{v:?}");
    }

    /// Rule 12: each flip injection turns a right report wrong, so the
    /// strict judgement is shown able to fire.
    #[test]
    fn the_flip_injections_are_reported() {
        let (f, t) = world();
        let before = census(&f, &t).wrong_total();
        for flip in [flip_matched_state, flip_matched_class] {
            let mut g = f.clone();
            let done = flip(&mut g, &t).expect("a report judged right");
            let r = census(&g, &t);
            assert_eq!(r.wrong_total(), before + 1, "{done}");
            assert!(!r.violations(true).is_empty(), "{done}");
        }
        let mut none = f.clone();
        none.census = None;
        assert!(flip_matched_state(&mut none, &t).is_none());
        assert!(flip_matched_class(&mut none, &t).is_none());
    }

    /// A truth object compared and not found is listed with its address.
    #[test]
    fn a_missed_object_is_listed() {
        let (mut f, t) = world();
        let c = f.census.as_mut().unwrap();
        c.objects.remove(1);
        let r = census(&f, &t);
        assert!(
            render(&r).contains(&format!("MISSED {:#x} Circle heap live", HEAP + 0x40)),
            "{}",
            render(&r)
        );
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
