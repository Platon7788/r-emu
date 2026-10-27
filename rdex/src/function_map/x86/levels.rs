//! Two-level sorted arrays for the containment index: a large base and a small
//! delta. A round's additions are merged into the delta; the delta is merged
//! into the base only once it exceeds an eighth of the base, so a late round
//! that adds a few instructions moves O(delta) words rather than the whole
//! index, and every element is copied O(log N) times over a whole build.
//! Queries read both levels; no answer depends on which level holds a row.
//! A merge into the base builds the new base beside the old one, so for its
//! duration the index holds up to twice its rows, which are each charged
//! once to the relation-entry bound.

/// One strong instruction start of one owner: 12 bytes. Rows are bounded by
/// the strong instructions of retained bodies, which the instruction-work
/// bound already bounds, and are charged to the relation-entry bound.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct Group {
    pub at: u32,
    pub owner: u32,
    pub len: u8,
}

fn merge<T: Copy + Ord>(a: &[T], b: &[T]) -> Vec<T> {
    let mut out = Vec::with_capacity(a.len() + b.len());
    let (mut i, mut j) = (0, 0);
    while i < a.len() && j < b.len() {
        if a[i] <= b[j] {
            out.push(a[i]);
            i += 1;
        } else {
            out.push(b[j]);
            j += 1;
        }
    }
    out.extend_from_slice(&a[i..]);
    out.extend_from_slice(&b[j..]);
    out
}

/// `(at, owner)`-sorted strong instruction starts.
#[derive(Default)]
pub(super) struct Groups {
    base: Vec<Group>,
    delta: Vec<Group>,
}
impl Groups {
    pub fn levels(&self) -> [&[Group]; 2] {
        [&self.base, &self.delta]
    }
    /// Add rows sorted by `(at, owner)`, none already present.
    pub fn add(&mut self, new: &[Group]) {
        if new.is_empty() {
            return;
        }
        self.delta = merge(&self.delta, new);
        if self.delta.len().saturating_mul(8) > self.base.len() {
            self.base = merge(&self.base, &std::mem::take(&mut self.delta));
        }
    }
    /// Every row whose start is `at`, from both levels.
    pub fn group(&self, at: u32) -> impl Iterator<Item = &Group> {
        self.levels().into_iter().flat_map(move |level| {
            let lo = level.partition_point(|g| g.at < at);
            level[lo..].iter().take_while(move |g| g.at == at)
        })
    }
    pub fn contains(&self, at: u32, owner: u32) -> bool {
        self.levels().into_iter().any(|level| {
            level
                .binary_search_by_key(&(at, owner), |g| (g.at, g.owner))
                .is_ok()
        })
    }
    pub fn take(&mut self) -> (Vec<Group>, Vec<Group>) {
        (
            std::mem::take(&mut self.base),
            std::mem::take(&mut self.delta),
        )
    }
}

/// `(lo, hi, owner)`: an owner's span, 12 bytes.
pub(super) type Span = (u32, u32, u32);
/// A sorted level of `(lo, hi, owner)` spans and its prefix maximum of `hi`.
#[derive(Default)]
struct Level {
    spans: Vec<(u32, u32, u32)>,
    max_hi: Vec<u32>,
}
impl Level {
    fn new(spans: Vec<(u32, u32, u32)>) -> Self {
        let mut hi = 0;
        let max_hi = spans
            .iter()
            .map(|&(_, end, _)| {
                hi = hi.max(end);
                hi
            })
            .collect();
        Self { spans, max_hi }
    }
}
/// Owner spans for containment lookups. Each level keeps its own prefix
/// maximum, recomputed only when that level changes: the delta on every
/// addition, the base only when the delta is merged into it.
#[derive(Default)]
pub(super) struct Spans {
    base: Level,
    delta: Level,
}
impl Spans {
    /// Add spans sorted by `(lo, hi, owner)`.
    pub fn add(&mut self, new: &[(u32, u32, u32)]) {
        if new.is_empty() {
            return;
        }
        let delta = merge(&self.delta.spans, new);
        if delta.len().saturating_mul(8) > self.base.spans.len() {
            let base = merge(&self.base.spans, &delta);
            self.base = Level::new(base);
            self.delta = Level::default();
        } else {
            self.delta = Level::new(delta);
        }
    }
    /// Visit, from both levels, every span with `lo <= target` whose level
    /// prefix maximum still exceeds `target`, until `visit` returns false.
    pub fn covering(&self, target: u32, mut visit: impl FnMut(u32, u32) -> bool) {
        for level in [&self.base, &self.delta] {
            let mut i = level.spans.partition_point(|&(lo, _, _)| lo <= target);
            while i > 0 {
                i -= 1;
                if level.max_hi[i] <= target {
                    break;
                }
                let (_, hi, owner) = level.spans[i];
                if !visit(owner, hi) {
                    return;
                }
            }
        }
    }
    pub fn take(&mut self) -> [Vec<Span>; 2] {
        [
            std::mem::take(&mut self.base).spans,
            std::mem::take(&mut self.delta).spans,
        ]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn levels_answer_as_one_sorted_index() {
        let mut groups = Groups::default();
        let rows = |v: &[(u32, u32)]| -> Vec<Group> {
            v.iter()
                .map(|&(at, owner)| Group { at, owner, len: 1 })
                .collect()
        };
        groups.add(&rows(&[(10, 1), (20, 1)]));
        groups.add(&rows(&[(10, 2)]));
        groups.add(&rows(&[(15, 3)]));
        assert_eq!(
            groups.group(10).map(|g| g.owner).collect::<Vec<_>>(),
            vec![1, 2]
        );
        assert!(groups.contains(15, 3) && !groups.contains(15, 1));
        let mut spans = Spans::default();
        spans.add(&[(0, 100, 7)]);
        for n in 0..20 {
            spans.add(&[(200 + n, 201 + n, n)]);
        }
        let mut seen = Vec::new();
        spans.covering(50, |owner, _| {
            seen.push(owner);
            true
        });
        assert_eq!(seen, vec![7]);
        seen.clear();
        spans.covering(205, |owner, hi| {
            if 205 < hi {
                seen.push(owner);
            }
            true
        });
        assert_eq!(seen, vec![5]);
    }
}
