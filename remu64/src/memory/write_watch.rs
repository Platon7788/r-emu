//! One optional, value-independent record of committed writes. The watched
//! window is fixed at 4 KiB even when the guest uses smaller memory regions.
use super::{CowMemory, EmulatorError, MemoryTrait, Result};
use std::{ops::Range, sync::Arc};
const SIZE: u64 = 4096;
#[derive(Clone)]
pub(super) struct Page {
    base: u64,
    bits: [u64; 64],
}
impl Page {
    pub(super) fn overlap(&self, start: u64, end: u64) -> Option<Range<usize>> {
        let lo = start.max(self.base);
        let hi = end.min(self.base + SIZE);
        (lo < hi).then(|| (lo - self.base) as usize..(hi - self.base) as usize)
    }
    fn contains_write(&self, at: u64) -> bool {
        let i = at.wrapping_sub(self.base);
        i < SIZE && self.bits[i as usize / 64] & (1u64 << (i % 64)) != 0
    }
}
impl<T: MemoryTrait<PS>, const PS: u64> CowMemory<T, PS> {
    /// Start a fresh byte-write witness for one aligned 4 KiB window. A valid
    /// call replaces any old window and forgets all its marks. Invalid input
    /// changes nothing. Fresh mappings, base bytes and page materialization
    /// do not count as writes. A clone initially shares history, then diverges.
    pub fn begin_write_watch(&mut self, base: u64) -> Result<()> {
        if !base.is_multiple_of(SIZE) || base.checked_add(SIZE).is_none() {
            return Err(EmulatorError::InvalidArgument(
                "write watch requires a representable, aligned 4 KiB interval".into(),
            ));
        }
        self.write_watch = Some(Arc::new(Page {
            base,
            bits: [0; 64],
        }));
        Ok(())
    }
    /// Whether a commit through a memory write, code patch, or padded write
    /// supplied this byte in the current window. Explicit zero counts. Raw
    /// mutable region borrows cannot attest which bytes were assigned and add
    /// no marks. False also covers no active watch or an address outside it.
    pub fn has_witnessed_write(&self, at: u64) -> bool {
        self.write_watch
            .as_ref()
            .is_some_and(|p| p.contains_write(at))
    }
    pub(super) fn mark_watch(&mut self, start: u64, end: u64, written: bool) {
        let Some(p) = &mut self.write_watch else {
            return;
        };
        let Some(range) = p.overlap(start, end) else {
            return;
        };
        let first = range.start / 64;
        let last = (range.end - 1) / 64;
        for (n, word) in Arc::make_mut(p).bits[first..=last].iter_mut().enumerate() {
            let i = first + n;
            let lo = range.start.saturating_sub(i * 64);
            let hi = (range.end - i * 64).min(64);
            let mask = (u64::MAX << lo) & (u64::MAX >> (64 - hi));
            if written {
                *word |= mask;
            } else {
                *word &= !mask;
            }
        }
    }
    pub(super) fn reset_write_watch(&mut self) {
        if let Some(p) = &mut self.write_watch {
            Arc::make_mut(p).bits.fill(0);
        }
    }
}
