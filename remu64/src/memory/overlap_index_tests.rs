//! Non-overlapping regions indexed by start: answer and bounded inspection cost.
use super::*;
use std::cell::Cell;
use std::rc::Rc;

struct Counted(MemoryRegion, Rc<Cell<usize>>);
impl RegionSlot for Counted {
    fn region(&self) -> &MemoryRegion {
        self.1.set(self.1.get() + 1);
        &self.0
    }
    fn into_region(self) -> MemoryRegion {
        self.0
    }
    fn from_region(_: MemoryRegion) -> Self {
        unreachable!("read-only query")
    }
}

#[test]
fn agrees_with_a_linear_reference_on_half_open_ranges() {
    let keys = [(0, 3), (3, 1), (7, 8), (15, 1), (31, 3), (55, 1)];
    let regions =
        BTreeMap::from(keys.map(|(base, n)| (base, MemoryRegion::new(base, n, Permission::READ))));
    for start in 0..59 {
        for end in start + 1..=59 {
            let expected: Vec<_> = keys
                .iter()
                .filter(|&&(base, len)| start < base + len as u64 && base < end)
                .map(|&(base, _)| base)
                .collect();
            assert_eq!(
                overlapping_starts(&regions, start, end),
                expected,
                "[{start}, {end})"
            );
        }
    }
    let top = u64::MAX;
    let high = BTreeMap::from([(top - 2, MemoryRegion::new(top - 2, 2, Permission::READ))]);
    assert_eq!(overlapping_starts(&high, top - 1, top), [top - 2]);
    assert!(overlapping_starts(&high, 0, top - 2).is_empty());
}

#[test]
fn a_small_edit_does_not_inspect_a_whole_fragmented_map() {
    const N: u64 = 2048;
    let visits = Rc::new(Cell::new(0));
    let regions: BTreeMap<_, _> = (0..N)
        .map(|i| {
            let start = 8 * i;
            (
                start,
                Counted(
                    MemoryRegion::new(start, 4, Permission::READ),
                    Rc::clone(&visits),
                ),
            )
        })
        .collect();
    for (start, end, expected) in [
        (8 * (N - 1) + 1, 8 * (N - 1) + 2, vec![8 * (N - 1)]),
        (8 * 79 + 4, 8 * 80, vec![]),
        (8 * 54 + 2, 8 * 56 + 1, vec![8 * 54, 8 * 55, 8 * 56]),
    ] {
        visits.set(0);
        assert_eq!(overlapping_starts(&regions, start, end), expected);
        let inspected = visits.get();
        eprintln!(
            "[{start},{end}) hits={} inspected={inspected}",
            expected.len()
        );
        assert!(
            inspected <= expected.len() + 1,
            "{inspected} region records inspected for {} hits",
            expected.len()
        );
    }
}
