//! Return evidence for the S1 experiment, built only from decoded walk CFGs.
//! Intraprocedural reachability is least (a loop alone cannot prove a ret).
//! Calls use the controller's greatest fixpoint, including recursive SCCs.
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};

#[derive(Clone, Default)]
pub(super) struct Step {
    pub successors: Vec<u32>,
    pub callee: Option<u32>,
    pub tail: Option<u32>,
    pub terminal: bool,
    pub blocked: bool,
}

#[derive(Default)]
pub(super) struct Graph {
    steps: Vec<Step>,
    reverse: Vec<Vec<usize>>,
    entry: Option<usize>,
    pub callees: BTreeSet<u32>,
}

impl Graph {
    pub fn new(start: u32, steps: BTreeMap<u32, Step>) -> Self {
        let index: HashMap<_, _> = steps.keys().enumerate().map(|(i, &at)| (at, i)).collect();
        let mut reverse = vec![Vec::new(); steps.len()];
        let mut callees = BTreeSet::new();
        for (i, step) in steps.values().enumerate() {
            if let Some(callee) = step.callee {
                callees.insert(callee);
            }
            if let Some(tail) = step.tail {
                callees.insert(tail);
            }
            for at in &step.successors {
                if let Some(&j) = index.get(at) {
                    reverse[j].push(i);
                }
            }
        }
        Self {
            entry: index.get(&start).copied(),
            steps: steps.into_values().collect(),
            reverse,
            callees,
        }
    }
}

#[derive(Default)]
pub(super) struct Solution {
    pub returning: BTreeSet<u32>,
    pub iterations: usize,
    pub visits: u64,
    pub bound: u64,
    pub complete: bool,
}

pub(super) fn solve(graphs: &BTreeMap<u32, &Graph>, tick: &mut dyn FnMut() -> bool) -> Solution {
    // At most F strict removals and one equality iteration. Each iteration
    // visits each CFG vertex and reverse edge at most once, plus F roots.
    // This is a size-derived proof bound, not an increase of a decode limit.
    let mut entries = BTreeMap::new();
    let mut steps = Vec::new();
    let mut reverse = Vec::new();
    for (&at, graph) in graphs {
        let offset = steps.len();
        if let Some(entry) = graph.entry {
            entries.insert(at, offset + entry);
        }
        steps.extend(&graph.steps);
        reverse.extend(
            graph
                .reverse
                .iter()
                .map(|v| v.iter().map(|i| offset + i).collect::<Vec<_>>()),
        );
    }
    for (i, step) in steps.iter().enumerate() {
        if let Some(tail) = step.tail.and_then(|at| entries.get(&at)) {
            reverse[*tail].push(i);
        }
    }
    let per_iteration = entries.len() as u64
        + steps.len() as u64
        + reverse.iter().map(|v| v.len() as u64).sum::<u64>();
    let mut result = Solution {
        bound: (graphs.len() as u64 + 1).saturating_mul(per_iteration),
        ..Default::default()
    };
    let mut assumed: BTreeSet<u32> = graphs.keys().copied().collect();
    for _ in 0..=graphs.len() {
        result.iterations += 1;
        // Tail edges participate in the least reachability search. A tail
        // SCC with no actual ret therefore cannot certify itself.
        let mut reached = vec![false; steps.len()];
        let mut queue = VecDeque::new();
        let allowed = |s: &Step| !s.blocked && s.callee.is_none_or(|c| assumed.contains(&c));
        for (i, step) in steps.iter().enumerate() {
            result.visits += 1;
            if tick() {
                return result;
            }
            if step.terminal && allowed(step) {
                reached[i] = true;
                queue.push_back(i);
            }
        }
        while let Some(i) = queue.pop_front() {
            for &parent in &reverse[i] {
                result.visits += 1;
                if tick() {
                    return result;
                }
                if !reached[parent] && allowed(steps[parent]) {
                    reached[parent] = true;
                    queue.push_back(parent);
                }
            }
        }
        let mut next = BTreeSet::new();
        for (&at, &entry) in &entries {
            result.visits += 1;
            if tick() {
                return result;
            }
            if reached[entry] {
                next.insert(at);
            }
        }
        if next == assumed {
            result.returning = next;
            result.complete = true;
            return result;
        }
        debug_assert!(next.is_subset(&assumed));
        assumed = next;
    }
    result
}

pub(super) fn import_returns(name: &str) -> bool {
    // Strip the x86 C/stdcall decoration only. In particular, do not use a
    // substring match that would turn a similarly named application API off.
    let name = name.split('@').next().unwrap_or(name);
    let name = name.strip_prefix('_').unwrap_or(name);
    !matches!(
        name,
        "ExitProcess"
            | "TerminateProcess"
            | "RtlExitUserProcess"
            | "ExitThread"
            | "FreeLibraryAndExitThread"
            | "RaiseException"
            | "CxxThrowException"
            | "_CxxThrowException"
            | "abort"
            | "exit"
            | "_exit"
            | "quick_exit"
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn greatest_calls_but_least_local_paths() {
        let a = Graph::new(
            1,
            BTreeMap::from([(
                1,
                Step {
                    callee: Some(2),
                    terminal: true,
                    ..Default::default()
                },
            )]),
        );
        let b = Graph::new(
            2,
            BTreeMap::from([(
                2,
                Step {
                    callee: Some(1),
                    terminal: true,
                    ..Default::default()
                },
            )]),
        );
        let loop_only = Graph::new(
            3,
            BTreeMap::from([(
                3,
                Step {
                    successors: vec![3],
                    ..Default::default()
                },
            )]),
        );
        let blocked = Graph::new(
            4,
            BTreeMap::from([(
                4,
                Step {
                    callee: Some(3),
                    terminal: true,
                    ..Default::default()
                },
            )]),
        );
        let r = solve(
            &BTreeMap::from([(1, &a), (2, &b), (3, &loop_only), (4, &blocked)]),
            &mut || false,
        );
        assert!(r.complete);
        assert_eq!(r.returning, BTreeSet::from([1, 2]));
        assert_eq!(r.iterations, 3);
        assert!(r.visits <= r.bound);
        let cancelled = solve(&BTreeMap::from([(1, &a)]), &mut || true);
        assert!(!cancelled.complete);
        assert!(cancelled.returning.is_empty());
    }
    #[test]
    fn named_imports_only() {
        for name in [
            "ExitProcess",
            "_ExitProcess@4",
            "_CxxThrowException",
            "__CxxThrowException@8",
            "abort",
            "exit",
            "_exit",
            "quick_exit",
        ] {
            assert!(!import_returns(name), "{name}");
        }
        for name in ["CreateFileW", "exit_extra", "application_abort", "#42"] {
            assert!(import_returns(name), "{name}");
        }
    }
}

#[cfg(test)]
mod tail_tests {
    use super::*;
    #[test]
    fn tail_cycle_without_ret_is_not_a_return_witness() {
        let a = Graph::new(
            1,
            BTreeMap::from([(
                1,
                Step {
                    tail: Some(2),
                    ..Default::default()
                },
            )]),
        );
        let b = Graph::new(
            2,
            BTreeMap::from([(
                2,
                Step {
                    tail: Some(1),
                    ..Default::default()
                },
            )]),
        );
        let r = solve(&BTreeMap::from([(1, &a), (2, &b)]), &mut || false);
        assert!(r.complete);
        assert!(r.returning.is_empty());
        let ret = Graph::new(
            2,
            BTreeMap::from([(
                2,
                Step {
                    terminal: true,
                    ..Default::default()
                },
            )]),
        );
        let r = solve(&BTreeMap::from([(1, &a), (2, &ret)]), &mut || false);
        assert_eq!(r.returning, BTreeSet::from([1, 2]));
    }
}
