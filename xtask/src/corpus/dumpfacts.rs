//! The facts `rdex`'s `corpus_facts` example reads out of one dump
//! (`rdex/examples/corpus_facts.rs` documents the lines), parsed here so
//! the comparators can be std-only and tested on synthetic facts.

use std::collections::{BTreeMap, BTreeSet};

/// The largest facts file read.
pub(crate) const MAX_FACTS_BYTES: u64 = 512 << 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Page {
    /// The bytes of the page the dump captured (4096 for a whole page).
    pub captured: u64,
    pub zero: bool,
    pub hash: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ModuleFact {
    pub base: u64,
    pub size: u64,
    pub timestamp: u64,
    pub checksum: u64,
    pub debug_id: String,
    pub debug_file: String,
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct BlockFact {
    pub width: u8,
    pub heap: u64,
    pub address: u64,
    pub user: Option<u64>,
    pub user_size: Option<u64>,
    pub size: u64,
    /// `busy`, `free`, or `internal:<kind>`.
    pub state: String,
    /// `backend`, `lfh`, `virtual`, `vs`, `pagerange`, `large`.
    pub origin: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct HeapFact {
    pub width: u8,
    pub base: u64,
    pub kind: String,
    pub front_end: String,
    pub discovery: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SegmentFact {
    pub width: u8,
    pub heap: u64,
    pub base: u64,
    /// `[base, first_block)` is the segment's own header.
    pub first_block: u64,
    pub end: u64,
}

/// Task K2: one object rdex's census reports (`cobject` line).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CensusObject {
    pub width: u8,
    /// The complete object's start.
    pub start: u64,
    /// The identity: `live`, `stale`, `embedded`, `array_element`,
    /// `not_captured` (task K2 fix round G5, ruling R2: the lifecycle is
    /// [`CensusObject::lifecycle`]).
    pub state: String,
    /// `proven`, `observed`, `candidate`.
    pub tier: String,
    /// `heap`, `stack`, `global`, `pool`, `array`, `embedded`, `other`.
    pub location: String,
    /// The vftable of the class rdex names, at that class's first vfptr:
    /// how the comparator maps it to the truth's class names.
    pub class_vftable: Option<u64>,
    /// `exact`, `at_least` or `unknown`.
    pub exactness: String,
    /// The proofs' rule ids.
    pub proofs: Vec<String>,
    /// The lifecycle, apart from the identity (fix round G5): `None` for a
    /// stale object.
    pub lifecycle: Option<CensusLifecycle>,
}

/// Task K2 fix round G5: what the census says a thread is doing to an
/// object, and on what basis (the `cobject` line's tenth column:
/// `<state>:complete` or `<state>:incomplete=<reason>+…`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct CensusLifecycle {
    /// `live`, `in_construction`, `in_destruction`, `unknown`.
    pub state: String,
    /// The completeness certificate held.
    pub complete: bool,
    /// Why not, when it did not.
    pub reasons: Vec<String>,
}

impl CensusLifecycle {
    /// `Live` on a `Complete` basis: the claim held to 100%.
    pub(crate) fn live_complete(&self) -> bool {
        self.state == "live" && self.complete
    }

    /// The tenth column, read. `-` is no lifecycle.
    fn parse(column: &str, n: usize) -> Result<Option<Self>, String> {
        if column == "-" {
            return Ok(None);
        }
        let (state, basis) = column
            .split_once(':')
            .ok_or_else(|| format!("facts line {n}: lifecycle `{column}` has no basis"))?;
        let (complete, reasons) = match basis.split_once('=') {
            None if basis == "complete" => (true, Vec::new()),
            Some(("incomplete", reasons)) => (
                false,
                reasons
                    .split('+')
                    .filter(|r| !r.is_empty())
                    .map(str::to_string)
                    .collect(),
            ),
            _ => return Err(format!("facts line {n}: lifecycle basis `{basis}`")),
        };
        if !matches!(
            state,
            "live" | "in_construction" | "in_destruction" | "unknown"
        ) {
            return Err(format!("facts line {n}: lifecycle state `{state}`"));
        }
        Ok(Some(Self {
            state: state.to_string(),
            complete,
            reasons,
        }))
    }

    /// The lifecycle facts written before fix round G5 implied (nine
    /// columns): `in_construction`/`in_destruction` states, `live` with
    /// `object.lifecycle.unknown` unknown, any other `live` claimed live —
    /// with no certificate, so on what was then the only basis there was.
    /// Kept so a census of an older rdex can be judged by the comparator
    /// that replaced it (the RED half of fix round G5).
    fn legacy(state: &str, proofs: &[String]) -> (String, Option<Self>) {
        let claimed = |s: &str| Self {
            state: s.to_string(),
            complete: true,
            reasons: Vec::new(),
        };
        match state {
            "in_construction" | "in_destruction" => ("live".to_string(), Some(claimed(state))),
            "stale" | "unverified" | "not_captured" => (state.to_string(), None),
            _ if proofs.iter().any(|p| p == "object.lifecycle.unknown") => (
                state.to_string(),
                Some(Self {
                    state: "unknown".to_string(),
                    complete: false,
                    reasons: vec!["legacy".to_string()],
                }),
            ),
            _ => (state.to_string(), Some(claimed("live"))),
        }
    }
}

/// Task K2: what rdex's census of one dump said (`census`, `cobject`,
/// `vword` and `crefusal` lines); `None` in facts that carry no census.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct CensusFacts {
    /// `ok`, or `refused:<code>`.
    pub status: String,
    /// Vptr-like words the scan found.
    pub candidates: u64,
    /// Of those, words no proof made an object.
    pub unverified: u64,
    pub objects: Vec<CensusObject>,
    /// `(width, address, value)` of every candidate word: the falsifier's
    /// input ("a vptr at a busy block's start" alone).
    pub words: Vec<(u8, u64, u64)>,
    /// `(code, subject)` of every part of the dump the census refused
    /// (`PE0190`..`PE0197`): what it could not look at, by name.
    pub refusals: Vec<(String, String)>,
    /// Task K2 fix round G4 (I-5): every object whose lifecycle the census
    /// left unknown, `(thread, start)` (`None`: every thread at once), whole.
    pub undecided: Vec<(Option<u32>, u64)>,
    /// Fix round G4 (I-4): `(width, address)` of every type descriptor the
    /// analysed modules' complete object locators name.
    pub type_descriptors: Vec<(u8, u64)>,
    /// Fix round G5b: `None` when the type recovery is proven complete
    /// (`ctypes closed`), else its reasons; `Some(["unsaid"])` from facts
    /// written before the line existed.
    pub types_open: Option<Vec<String>>,
    /// Fix round G5b: how each thread world's StackBase was established, by
    /// source or failure (`cstackbase` lines).
    pub stack_bases: std::collections::BTreeMap<String, u64>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Facts {
    pub sha256: String,
    pub size: u64,
    /// `native` or `native-of-wow64`.
    pub view: String,
    /// Stream type to its size.
    pub streams: BTreeMap<u32, u64>,
    pub ranges: Vec<(u64, u64)>,
    pub pages: BTreeMap<u64, Page>,
    pub modules: Vec<ModuleFact>,
    pub threads: BTreeSet<u64>,
    pub heaps: Vec<HeapFact>,
    pub segments: Vec<SegmentFact>,
    pub blocks: Vec<BlockFact>,
    /// `(width, heap or None for the world, code)`.
    pub refusals: Vec<(u8, Option<u64>, String)>,
    /// The probed words: `None` when the dump does not hold the address.
    pub words: BTreeMap<u64, Option<u64>>,
    /// `(ranges the memory view dropped as overlapping, bytes two kept
    /// ranges both carry)`.
    pub overlap: (u64, u64),
    /// Each thread's stack as the thread list records it: `(thread,
    /// start, end, words the extractor read)`.
    pub stacks: Vec<(u64, u64, u64, u64)>,
    /// The 32-bit words of those stacks the dump holds, by address.
    pub swords: BTreeMap<u64, u32>,
    /// Task K2: rdex's object census, when the facts carry one.
    pub census: Option<CensusFacts>,
}

fn hex(s: &str, line: usize) -> Result<u64, String> {
    u64::from_str_radix(s, 16).map_err(|_| format!("facts line {line}: `{s}` is not hex"))
}

fn opt(s: &str, line: usize) -> Result<Option<u64>, String> {
    if s == "-" {
        Ok(None)
    } else {
        hex(s, line).map(Some)
    }
}

pub(crate) fn parse(text: &str) -> Result<Facts, String> {
    let mut f = Facts::default();
    let mut header = false;
    let mut end = None;
    for (i, line) in text.lines().enumerate() {
        let n = i + 1;
        let c: Vec<&str> = line.split('\t').collect();
        let want = |k: usize| -> Result<(), String> {
            if c.len() == k {
                Ok(())
            } else {
                Err(format!(
                    "facts line {n}: `{}` has {} fields, not {k}",
                    c[0],
                    c.len()
                ))
            }
        };
        if end.is_some() {
            return Err(format!("facts line {n}: a line after `end`"));
        }
        match c[0] {
            "facts" => {
                want(5)?;
                if c[1] != "1" {
                    return Err(format!("facts schema {}", c[1]));
                }
                f.sha256 = c[2].to_string();
                f.size = hex(c[3], n)?;
                f.view = c[4].to_string();
                header = true;
            }
            _ if !header => return Err(format!("facts line {n}: no `facts` header first")),
            "stream" => {
                want(3)?;
                f.streams.insert(hex(c[1], n)? as u32, hex(c[2], n)?);
            }
            "range" => {
                want(3)?;
                f.ranges.push((hex(c[1], n)?, hex(c[2], n)?));
            }
            "page" => {
                want(5)?;
                let page = Page {
                    captured: hex(c[2], n)?,
                    zero: c[3] == "1",
                    hash: hex(c[4], n)?,
                };
                let at = hex(c[1], n)?;
                // The extractor writes one line per page, its captured
                // parts merged: a second line is a defect, not merged here.
                if f.pages.insert(at, page).is_some() {
                    return Err(format!("facts line {n}: page {at:x} listed twice"));
                }
            }
            "stack" => {
                want(5)?;
                f.stacks
                    .push((hex(c[1], n)?, hex(c[2], n)?, hex(c[3], n)?, hex(c[4], n)?));
            }
            "sword" => {
                want(3)?;
                let v = u32::try_from(hex(c[2], n)?)
                    .map_err(|_| format!("facts line {n}: a stack word wider than 32 bits"))?;
                f.swords.insert(hex(c[1], n)?, v);
            }
            "overlap" => {
                want(3)?;
                f.overlap = (hex(c[1], n)?, hex(c[2], n)?);
            }
            "module" => {
                want(8)?;
                f.modules.push(ModuleFact {
                    base: hex(c[1], n)?,
                    size: hex(c[2], n)?,
                    timestamp: hex(c[3], n)?,
                    checksum: hex(c[4], n)?,
                    debug_id: c[5].to_string(),
                    debug_file: c[6].to_string(),
                    name: c[7].to_string(),
                });
            }
            "thread" => {
                want(2)?;
                f.threads.insert(hex(c[1], n)?);
            }
            "heap" => {
                want(6)?;
                f.heaps.push(HeapFact {
                    width: c[1].parse().map_err(|_| format!("facts line {n}: width"))?,
                    base: hex(c[2], n)?,
                    kind: c[3].to_string(),
                    front_end: c[4].to_string(),
                    discovery: c[5].to_string(),
                });
            }
            "segment" => {
                want(6)?;
                f.segments.push(SegmentFact {
                    width: c[1].parse().map_err(|_| format!("facts line {n}: width"))?,
                    heap: hex(c[2], n)?,
                    base: hex(c[3], n)?,
                    first_block: hex(c[4], n)?,
                    end: hex(c[5], n)?,
                });
            }
            "block" => {
                want(9)?;
                f.blocks.push(BlockFact {
                    width: c[1].parse().map_err(|_| format!("facts line {n}: width"))?,
                    heap: hex(c[2], n)?,
                    address: hex(c[3], n)?,
                    user: opt(c[4], n)?,
                    user_size: opt(c[5], n)?,
                    size: hex(c[6], n)?,
                    state: c[7].to_string(),
                    origin: c[8].to_string(),
                });
            }
            "refusal" => {
                want(4)?;
                f.refusals.push((
                    c[1].parse().map_err(|_| format!("facts line {n}: width"))?,
                    opt(c[2], n)?,
                    c[3].to_string(),
                ));
            }
            "word" => {
                want(3)?;
                let v = if c[2] == "absent" {
                    None
                } else {
                    Some(hex(c[2], n)?)
                };
                f.words.insert(hex(c[1], n)?, v);
            }
            "census" => {
                want(4)?;
                if f.census.is_some() {
                    return Err(format!("facts line {n}: a second `census` line"));
                }
                f.census = Some(CensusFacts {
                    status: c[1].to_string(),
                    candidates: hex(c[2], n)?,
                    unverified: hex(c[3], n)?,
                    // Facts written before fix round G5b say nothing of
                    // the type recovery: not a closed world.
                    types_open: Some(vec!["unsaid".to_string()]),
                    ..CensusFacts::default()
                });
            }
            "cobject" => {
                // Ten columns since fix round G5 (the lifecycle); nine
                // before it, read by [`CensusLifecycle::legacy`].
                if c.len() != 10 {
                    want(9)?;
                }
                let census = f
                    .census
                    .as_mut()
                    .ok_or_else(|| format!("facts line {n}: `cobject` before `census`"))?;
                let proofs: Vec<String> = if c[8] == "-" {
                    Vec::new()
                } else {
                    c[8].split(',').map(str::to_string).collect()
                };
                let (state, lifecycle) = if c.len() == 10 {
                    (c[3].to_string(), CensusLifecycle::parse(c[9], n)?)
                } else {
                    CensusLifecycle::legacy(c[3], &proofs)
                };
                census.objects.push(CensusObject {
                    width: c[1].parse().map_err(|_| format!("facts line {n}: width"))?,
                    start: hex(c[2], n)?,
                    state,
                    tier: c[4].to_string(),
                    location: c[5].to_string(),
                    class_vftable: opt(c[6], n)?,
                    exactness: c[7].to_string(),
                    proofs,
                    lifecycle,
                });
            }
            "vword" => {
                want(4)?;
                let census = f
                    .census
                    .as_mut()
                    .ok_or_else(|| format!("facts line {n}: `vword` before `census`"))?;
                census.words.push((
                    c[1].parse().map_err(|_| format!("facts line {n}: width"))?,
                    hex(c[2], n)?,
                    hex(c[3], n)?,
                ));
            }
            "cundecided" => {
                want(4)?;
                let census = f
                    .census
                    .as_mut()
                    .ok_or_else(|| format!("facts line {n}: `cundecided` before `census`"))?;
                let thread = match c[1] {
                    "*" => None,
                    id => Some(
                        id.parse()
                            .map_err(|_| format!("facts line {n}: `cundecided` thread"))?,
                    ),
                };
                census.undecided.push((thread, hex(c[3], n)?));
            }
            "ctypes" => {
                want(3)?;
                let census = f
                    .census
                    .as_mut()
                    .ok_or_else(|| format!("facts line {n}: `ctypes` before `census`"))?;
                census.types_open = match (c[1], c[2]) {
                    ("closed", "-") => None,
                    ("open", reasons) if !reasons.is_empty() => {
                        Some(reasons.split('+').map(str::to_string).collect())
                    }
                    _ => return Err(format!("facts line {n}: `ctypes` {} {}", c[1], c[2])),
                };
            }
            "cstackbase" => {
                want(3)?;
                let census = f
                    .census
                    .as_mut()
                    .ok_or_else(|| format!("facts line {n}: `cstackbase` before `census`"))?;
                let count: u64 = c[2]
                    .parse()
                    .map_err(|_| format!("facts line {n}: `cstackbase` count"))?;
                census.stack_bases.insert(c[1].to_string(), count);
            }
            "ctd" => {
                want(3)?;
                let census = f
                    .census
                    .as_mut()
                    .ok_or_else(|| format!("facts line {n}: `ctd` before `census`"))?;
                census.type_descriptors.push((
                    c[1].parse().map_err(|_| format!("facts line {n}: width"))?,
                    hex(c[2], n)?,
                ));
            }
            "crefusal" => {
                want(3)?;
                let census = f
                    .census
                    .as_mut()
                    .ok_or_else(|| format!("facts line {n}: `crefusal` before `census`"))?;
                if c[1].is_empty() {
                    return Err(format!("facts line {n}: `crefusal` without a code"));
                }
                census.refusals.push((c[1].to_string(), c[2].to_string()));
            }
            "end" => {
                want(2)?;
                end = Some(hex(c[1], n)?);
            }
            other => return Err(format!("facts line {n}: unknown kind `{other}`")),
        }
    }
    match end {
        None => Err("facts: no `end` line: the file was cut short".to_string()),
        Some(count) if count != f.blocks.len() as u64 => Err(format!(
            "facts: `end` says {count} blocks, the file has {}",
            f.blocks.len()
        )),
        Some(_) => Ok(f),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "facts\t1\tab\t10\tnative\nstream\t3\tc4\nrange\t1000\t3000\npage\t1000\t1000\t0\t12\npage\t2000\t1000\t1\t34\nmodule\t400000\t1000\t5\t0\tid\tw.pdb\tw.exe\nthread\t10\nheap\t64\t500000\tNt\tLfh\tHeapList\nblock\t64\t500000\t500000\t500010\t20\t40\tbusy\tbackend\nrefusal\t32\t-\tPE0001\nword\t500010\tdeadbeef\nword\t9\tabsent\nend\t1\n";

    #[test]
    fn the_facts_lines_are_read() {
        let f = parse(SAMPLE).unwrap();
        assert_eq!(f.pages.len(), 2);
        assert!(f.pages[&0x2000].zero);
        assert_eq!(f.blocks[0].user, Some(0x500010));
        assert_eq!(f.words[&9], None);
        assert_eq!(f.words[&0x500010], Some(0xdeadbeef));
        assert_eq!(f.refusals, vec![(32, None, "PE0001".to_string())]);
    }

    /// Task K2: the census lines are read, and a census line out of place
    /// is refused rather than dropped.
    #[test]
    fn the_census_lines_are_read_and_misplaced_ones_refused() {
        let with = SAMPLE.replace(
            "end\t1\n",
            "census\tok\t3\t1\ncobject\t64\t500010\tlive\tproven\theap\t401000\texact\tobject.heap,object.reach\ncobject\t64\t500100\tstale\tcandidate\theap\t-\tat_least\t-\nvword\t64\t500010\t401000\nend\t1\n",
        );
        let f = parse(&with).unwrap();
        let c = f.census.expect("a census");
        assert_eq!(
            (c.status.as_str(), c.candidates, c.unverified),
            ("ok", 3, 1)
        );
        assert_eq!(c.objects.len(), 2);
        assert_eq!(c.objects[0].proofs, vec!["object.heap", "object.reach"]);
        assert_eq!(c.objects[1].class_vftable, None);
        assert!(c.objects[1].proofs.is_empty());
        assert_eq!(c.words, vec![(64, 0x500010, 0x401000)]);
        assert!(parse(SAMPLE).unwrap().census.is_none());
        let orphan = SAMPLE.replace("end\t1\n", "vword\t64\t1\t2\nend\t1\n");
        assert!(parse(&orphan).unwrap_err().contains("before `census`"));
        let twice = with.replace("vword", "census\tok\t0\t0\nvword");
        assert!(parse(&twice).unwrap_err().contains("second `census`"));
    }

    /// Fix round G5b: the type recovery's condition and the StackBase
    /// sources are read; facts without them are not a closed world.
    #[test]
    fn the_types_and_stack_base_lines_are_read() {
        let with =
            |tail: &str| SAMPLE.replace("end\t1\n", &format!("census\tok\t0\t0\n{tail}end\t1\n"));
        let read = |tail: &str| parse(&with(tail)).map(|f| f.census.unwrap());
        let c = read("ctypes\tclosed\t-\ncstackbase\tdescriptor\t15\n").unwrap();
        assert_eq!(c.types_open, None);
        assert_eq!(c.stack_bases["descriptor"], 15);
        let c = read("ctypes\topen\tmodules_cut+code_unread\n").unwrap();
        assert_eq!(
            c.types_open,
            Some(vec!["modules_cut".to_string(), "code_unread".to_string()])
        );
        assert_eq!(
            read("").unwrap().types_open,
            Some(vec!["unsaid".to_string()])
        );
        assert!(read("ctypes\tmaybe\t-\n").is_err());
        assert!(read("cstackbase\tdescriptor\tmany\n").is_err());
    }

    /// Fix round G5: the lifecycle column is read, a malformed one refused,
    /// and a nine-column line of an older rdex read by what it implied.
    #[test]
    fn the_lifecycle_column_is_read_and_the_old_one_implied() {
        let line = |tail: &str| {
            SAMPLE.replace(
                "end\t1\n",
                &format!("census\tok\t1\t0\ncobject\t64\t500010\tlive\tobserved\theap\t401000\texact\tobject.heap{tail}\nend\t1\n"),
            )
        };
        let read = |tail: &str| parse(&line(tail)).map(|f| f.census.unwrap().objects[0].clone());
        let o = read("\tlive:complete").unwrap();
        assert!(o.lifecycle.as_ref().unwrap().live_complete());
        let o = read("\tunknown:incomplete=no_threads+stack_gap").unwrap();
        let l = o.lifecycle.unwrap();
        assert_eq!((l.state.as_str(), l.complete), ("unknown", false));
        assert_eq!(l.reasons, vec!["no_threads", "stack_gap"]);
        assert_eq!(read("\t-").unwrap().lifecycle, None);
        assert!(read("\tlive").is_err());
        assert!(read("\tlive:maybe").is_err());
        assert!(read("\tsleeping:complete").is_err());
        // Nine columns: what an older rdex implied.
        let o = read("").unwrap();
        assert!(o.lifecycle.unwrap().live_complete());
        let old = line("").replace("\tlive\tobserved", "\tin_construction\tcandidate");
        let o = parse(&old).unwrap().census.unwrap().objects[0].clone();
        assert_eq!(o.state, "live");
        assert_eq!(o.lifecycle.unwrap().state, "in_construction");
        let o = read(",object.lifecycle.unknown").unwrap();
        assert_eq!(o.lifecycle.unwrap().state, "unknown");
        assert!(parse(&line("\tlive:complete\textra")).is_err());
    }

    /// Task K2: a census refusal is read with its code and subject; one
    /// before the census line, or with a field missing, is refused, and the
    /// cut-file check still holds with refusals present.
    #[test]
    fn the_census_refusals_are_read_and_misplaced_ones_refused() {
        let with = SAMPLE.replace(
            "end\t1\n",
            "census\tok\t0\t0\ncrefusal\tPE0191\tthread 7 32-bit stack\ncrefusal\tPE0191\tthread 9 32-bit stack\ncrefusal\tPE0193\tstack 1000\nend\t1\n",
        );
        let c = parse(&with).unwrap().census.expect("a census");
        assert_eq!(
            c.refusals,
            vec![
                ("PE0191".to_string(), "thread 7 32-bit stack".to_string()),
                ("PE0191".to_string(), "thread 9 32-bit stack".to_string()),
                ("PE0193".to_string(), "stack 1000".to_string()),
            ]
        );
        let orphan = SAMPLE.replace("end\t1\n", "crefusal\tPE0191\tx\nend\t1\n");
        assert!(parse(&orphan).unwrap_err().contains("before `census`"));
        let short = with.replace("crefusal\tPE0193\tstack 1000", "crefusal\tPE0193");
        assert!(parse(&short).unwrap_err().contains("not 3"));
        let empty = with.replace("crefusal\tPE0193", "crefusal\t");
        assert!(parse(&empty).unwrap_err().contains("without a code"));
        assert!(
            parse(&with.replace("end\t1\n", ""))
                .unwrap_err()
                .contains("cut short")
        );
        assert!(parse(&with.replace("crefusal", "crefused")).is_err());
    }

    /// One fact per page: the extractor merges a page's captured parts
    /// itself, so a second line for a page is a defect, never merged here.
    #[test]
    fn a_page_listed_twice_is_refused() {
        let twice = SAMPLE.replace("page\t2000", "page\t1000");
        assert!(parse(&twice).unwrap_err().contains("twice"));
    }

    #[test]
    fn a_cut_or_padded_facts_file_is_refused() {
        assert!(
            parse(&SAMPLE.replace("end\t1\n", ""))
                .unwrap_err()
                .contains("cut short")
        );
        assert!(parse(&SAMPLE.replace("end\t1", "end\t2")).is_err());
        assert!(parse(&format!("{SAMPLE}thread\t1\n")).is_err());
        assert!(parse(&SAMPLE.replace("facts\t1\tab\t10\tnative\n", "")).is_err());
        assert!(parse(&SAMPLE.replace("thread\t10", "thread\t10\t11")).is_err());
        assert!(parse(&SAMPLE.replace("thread\t10", "bogus\t10")).is_err());
    }
}
