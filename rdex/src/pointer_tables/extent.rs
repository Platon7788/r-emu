//! Shared original ranges and their once-built membership/hash indexes.

use std::collections::hash_map::DefaultHasher;
use std::fmt;
use std::hash::{Hash, Hasher};
use std::ops::Deref;
use std::sync::Arc;

/// Immutable, shared `.pdata` ranges in their original primary-first order.
///
/// Construct with `ranges.into()` from a `Vec<(u64, u64)>`. Clones share both
/// the original ranges and a sorted union used by [`super::FunctionExtent::contains`].
/// Debug and serde expose only the original sequence. Equality keeps that
/// order significant; hashing reads a digest computed once at construction.
#[derive(Clone)]
pub struct ExtentRanges(Arc<Indexed>);

const _: () = {
    const fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<ExtentRanges>();
    assert_send_sync::<super::PtrTable>();
    assert_send_sync::<super::JumpSite>();
};

struct Indexed {
    original: Vec<(u64, u64)>,
    union: Vec<(u64, u64)>,
    hash: u64,
    span: (u64, u64),
}

impl From<Vec<(u64, u64)>> for ExtentRanges {
    fn from(original: Vec<(u64, u64)>) -> Self {
        let mut hasher = DefaultHasher::new();
        original.hash(&mut hasher);
        let hash = hasher.finish();
        let span = (
            original.iter().map(|r| r.0).min().unwrap_or(0),
            original.iter().map(|r| r.1).max().unwrap_or(0),
        );
        let mut union: Vec<_> = original.iter().copied().filter(|&(b, e)| b < e).collect();
        union.sort_unstable();
        let mut kept = 0;
        for i in 0..union.len() {
            let (begin, end) = union[i];
            if kept > 0 && begin <= union[kept - 1].1 {
                union[kept - 1].1 = union[kept - 1].1.max(end);
            } else {
                union[kept] = (begin, end);
                kept += 1;
            }
        }
        union.truncate(kept);
        // Both vector capacities, the index and the Arc allocation remain
        // ordinary measured allocations: no leaked cache or uncharged arena.
        Self(Arc::new(Indexed {
            original,
            union,
            hash,
            span,
        }))
    }
}

impl ExtentRanges {
    #[cfg(test)]
    fn shares_allocation(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }

    /// The original, primary-first ranges, without copying them.
    pub fn as_slice(&self) -> &[(u64, u64)] {
        &self.0.original
    }

    pub(super) fn contains_va(&self, va: u64) -> bool {
        let at = self.0.union.partition_point(|&(begin, _)| begin <= va);
        at > 0 && va < self.0.union[at - 1].1
    }

    pub(super) fn span(&self) -> (u64, u64) {
        self.0.span
    }
}

impl Deref for ExtentRanges {
    type Target = [(u64, u64)];

    fn deref(&self) -> &Self::Target {
        self.as_slice()
    }
}

impl<'a> IntoIterator for &'a ExtentRanges {
    type Item = &'a (u64, u64);
    type IntoIter = std::slice::Iter<'a, (u64, u64)>;

    fn into_iter(self) -> Self::IntoIter {
        self.as_slice().iter()
    }
}

impl fmt::Debug for ExtentRanges {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.as_slice().fmt(f)
    }
}

impl PartialEq for ExtentRanges {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0) || self.0.original == other.0.original
    }
}

impl Eq for ExtentRanges {}

impl PartialEq<[(u64, u64)]> for ExtentRanges {
    fn eq(&self, other: &[(u64, u64)]) -> bool {
        self.as_slice() == other
    }
}

impl PartialEq<Vec<(u64, u64)>> for ExtentRanges {
    fn eq(&self, other: &Vec<(u64, u64)>) -> bool {
        self.as_slice() == other.as_slice()
    }
}

impl From<&[(u64, u64)]> for ExtentRanges {
    fn from(ranges: &[(u64, u64)]) -> Self {
        ranges.to_vec().into()
    }
}

impl FromIterator<(u64, u64)> for ExtentRanges {
    fn from_iter<T: IntoIterator<Item = (u64, u64)>>(iter: T) -> Self {
        Vec::from_iter(iter).into()
    }
}

impl Default for ExtentRanges {
    fn default() -> Self {
        Vec::new().into()
    }
}

impl Hash for ExtentRanges {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.0.hash.hash(state);
    }
}

#[cfg(feature = "serde")]
impl serde::Serialize for ExtentRanges {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serde::Serialize::serialize(self.as_slice(), serializer)
    }
}

#[cfg(feature = "serde")]
impl<'de> serde::Deserialize<'de> for ExtentRanges {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        <Vec<(u64, u64)> as serde::Deserialize>::deserialize(deserializer).map(Self::from)
    }
}

#[cfg(test)]
#[path = "extent_sharing_test.rs"]
mod sharing_test;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pointer_tables::FunctionExtent;

    #[test]
    fn slice_and_vector_conveniences_preserve_original_ranges() {
        let original = vec![(10, 20), (0, 5), (10, 20)];
        let ranges = ExtentRanges::from(original.as_slice());
        assert_eq!(ranges, original);
        assert_eq!(ranges, original[..]);
        assert!(ranges.contains(&(10, 20)));
        assert_eq!(original.iter().copied().collect::<ExtentRanges>(), ranges);
        assert!(ExtentRanges::default().is_empty());
    }

    #[test]
    fn indexed_contains_matches_the_old_scan_and_clones_share_storage() {
        let mut random = 0xc053_77ee_a923_042du64;
        let mut next = || {
            random ^= random << 13;
            random ^= random >> 7;
            random ^= random << 17;
            random
        };
        for case in 0..64 {
            let mut old = vec![(u64::MAX - 8, u64::MAX), (0, 1), (9, 3), (8, 8)];
            old.extend((0..512).map(|_| {
                let begin = next() % 4096;
                let end = if case % 4 == 0 {
                    next() % 4096
                } else {
                    begin + next() % 16
                };
                (begin, end)
            }));
            let ranges = ExtentRanges::from(old.clone());
            let cloned = ranges.clone();
            assert!(Arc::ptr_eq(&ranges.0, &cloned.0));
            assert_eq!(ranges.as_slice(), old);
            assert_eq!(format!("{ranges:#x?}"), format!("{old:#x?}"));
            let equal = ExtentRanges::from(old.clone());
            assert_eq!(ranges, equal);
            let hash = |value: &ExtentRanges| {
                let mut hasher = DefaultHasher::new();
                value.hash(&mut hasher);
                hasher.finish()
            };
            assert_eq!(hash(&ranges), hash(&equal));
            let extent = FunctionExtent::Pdata { ranges };
            for va in (0..4098).chain([u64::MAX - 9, u64::MAX - 8, u64::MAX - 1, u64::MAX]) {
                assert_eq!(
                    extent.contains(va),
                    old.iter().any(|&(b, e)| b <= va && va < e)
                );
            }
        }
        let empty = ExtentRanges::from(Vec::new());
        assert!(!empty.contains_va(0));
        assert!(!empty.contains_va(u64::MAX));
    }
}
