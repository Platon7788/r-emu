//! The heap walker's view of captured memory: whole reads or nothing.
//!
//! A read answers `None` when any byte of the range is not captured; the
//! walker turns that into a `NotCaptured` gap or refusal, never into zeros.
//! The trait exists so the walker can run over a dump
//! ([`MinidumpMemory`](crate::minidump_memory::MinidumpMemory)) and over the
//! synthetic plain-data layouts of the unit tests and proptests alike.

use remu64::memory::MemoryTrait;

/// Captured bytes, by address.
pub(crate) trait HeapBytes {
    /// Fill `out` from `address`, or `false` when any byte is not captured.
    fn read_into(&self, address: u64, out: &mut [u8]) -> bool;
    /// The start and length of every captured region, ascending.
    fn region_spans(&self) -> Vec<(u64, u64)>;
    /// The bytes of the captured region holding `address`, from `address`
    /// to the region's end, when one does: the scan reads through this so it
    /// costs no copy.
    fn bytes_from(&self, address: u64) -> Option<&[u8]>;
}

impl HeapBytes for crate::minidump_memory::MinidumpMemory<'_> {
    fn read_into(&self, address: u64, out: &mut [u8]) -> bool {
        if address.checked_add(out.len() as u64).is_none() {
            return false;
        }
        self.read(address, out).is_ok()
    }

    fn region_spans(&self) -> Vec<(u64, u64)> {
        self.regions()
            .map(|region| (region.address, region.data.len() as u64))
            .collect()
    }

    fn bytes_from(&self, address: u64) -> Option<&[u8]> {
        let region = self.find_region(address)?;
        let offset = usize::try_from(address.checked_sub(region.address)?).ok()?;
        region.data.get(offset..)
    }
}

/// Captured bytes as borrowed regions `(start, bytes)`, for the fuzz
/// target's door (`walk_regions`). Sorted by start on construction;
/// a region overlapping the one before it is left out, as
/// `MinidumpMemory` leaves out a range it cannot place.
pub(crate) struct Regions<'a> {
    regions: Vec<(u64, &'a [u8])>,
}

impl<'a> Regions<'a> {
    pub(crate) fn new(regions: &[(u64, &'a [u8])]) -> Self {
        let mut sorted: Vec<(u64, &'a [u8])> = regions
            .iter()
            .copied()
            .filter(|(start, bytes)| {
                !bytes.is_empty() && start.checked_add(bytes.len() as u64).is_some()
            })
            .collect();
        sorted.sort_by_key(|&(start, _)| start);
        let mut kept: Vec<(u64, &'a [u8])> = Vec::new();
        for (start, bytes) in sorted {
            if let Some(&(previous, previous_bytes)) = kept.last()
                && start < previous + previous_bytes.len() as u64
            {
                continue;
            }
            kept.push((start, bytes));
        }
        Regions { regions: kept }
    }

    fn region_of(&self, address: u64) -> Option<(u64, &'a [u8])> {
        let index = self.regions.partition_point(|&(start, _)| start <= address);
        let &(start, bytes) = self.regions.get(index.checked_sub(1)?)?;
        (address - start < bytes.len() as u64).then_some((start, bytes))
    }
}

impl HeapBytes for Regions<'_> {
    fn read_into(&self, address: u64, out: &mut [u8]) -> bool {
        let mut at = address;
        let mut done = 0usize;
        while done < out.len() {
            let Some((start, bytes)) = self.region_of(at) else {
                return false;
            };
            let offset = (at - start) as usize;
            let take = (bytes.len() - offset).min(out.len() - done);
            if take == 0 {
                // Only a region that ends where `at` is could give nothing;
                // `region_of` never answers one, and a loop that cannot
                // advance must not spin.
                return false;
            }
            out[done..done + take].copy_from_slice(&bytes[offset..offset + take]);
            done += take;
            // No region ends past the address space (`new` leaves one out),
            // so this cannot wrap.
            at = at.saturating_add(take as u64);
        }
        true
    }

    fn region_spans(&self) -> Vec<(u64, u64)> {
        self.regions
            .iter()
            .map(|&(start, bytes)| (start, bytes.len() as u64))
            .collect()
    }

    fn bytes_from(&self, address: u64) -> Option<&[u8]> {
        let (start, bytes) = self.region_of(address)?;
        bytes.get((address - start) as usize..)
    }
}

/// A width-aware reader over [`HeapBytes`].
#[derive(Clone, Copy)]
pub(crate) struct Reader<'m> {
    pub bytes: &'m dyn HeapBytes,
    /// 4 or 8.
    pub ptr: u64,
}

impl<'m> Reader<'m> {
    pub fn new(bytes: &'m dyn HeapBytes, ptr: u64) -> Self {
        Reader { bytes, ptr }
    }

    pub fn read<const N: usize>(&self, address: u64) -> Option<[u8; N]> {
        let mut out = [0u8; N];
        self.bytes.read_into(address, &mut out).then_some(out)
    }

    pub fn u8(&self, address: u64) -> Option<u8> {
        self.read::<1>(address).map(|b| b[0])
    }

    pub fn u16(&self, address: u64) -> Option<u16> {
        self.read::<2>(address).map(u16::from_le_bytes)
    }

    pub fn u32(&self, address: u64) -> Option<u32> {
        self.read::<4>(address).map(u32::from_le_bytes)
    }

    pub fn u64(&self, address: u64) -> Option<u64> {
        self.read::<8>(address).map(u64::from_le_bytes)
    }

    /// `base + offset`, `None` past the end of the address space: every
    /// address the walker forms from a value the dump holds goes through
    /// this, so a hostile pointer is an unreadable field, never an overflow.
    pub fn at(base: u64, offset: u64) -> Option<u64> {
        base.checked_add(offset)
    }

    /// The `u16` at `base + offset`.
    pub fn u16_at(&self, base: u64, offset: u64) -> Option<u16> {
        self.u16(Self::at(base, offset)?)
    }

    /// The `u32` at `base + offset`.
    pub fn u32_at(&self, base: u64, offset: u64) -> Option<u32> {
        self.u32(Self::at(base, offset)?)
    }

    /// The pointer at `base + offset`.
    pub fn ptr_at(&self, base: u64, offset: u64) -> Option<u64> {
        self.ptr(Self::at(base, offset)?)
    }

    /// A pointer of this reader's width.
    pub fn ptr(&self, address: u64) -> Option<u64> {
        if self.ptr == 8 {
            self.u64(address)
        } else {
            self.u32(address).map(u64::from)
        }
    }

    /// Whether every byte of `[address, address + len)` is captured, region
    /// by region, so no buffer is sized by `len`.
    pub fn captured(&self, address: u64, len: u64) -> bool {
        let Some(end) = address.checked_add(len) else {
            return false;
        };
        let mut at = address;
        while at < end {
            match self.bytes.bytes_from(at) {
                Some(rest) if !rest.is_empty() => at = at.saturating_add(rest.len() as u64),
                _ => return false,
            }
        }
        true
    }

    /// The captured bytes `[address, address + len)` as one slice, when one
    /// region holds all of them.
    pub fn slice(&self, address: u64, len: u64) -> Option<&'m [u8]> {
        let len = usize::try_from(len).ok()?;
        self.bytes.bytes_from(address)?.get(..len)
    }
}

/// Plain-data captured memory for the unit tests and proptests: regions as
/// owned byte vectors, keyed by start.
#[cfg(test)]
#[derive(Default, Clone, Debug)]
pub(crate) struct Synthetic {
    pub regions: std::collections::BTreeMap<u64, Vec<u8>>,
}

#[cfg(test)]
impl Synthetic {
    /// Map `bytes` at `address` (regions must not overlap).
    pub fn map(&mut self, address: u64, bytes: Vec<u8>) {
        self.regions.insert(address, bytes);
    }

    /// Write `bytes` at `address`, inside a mapped region.
    pub fn write(&mut self, address: u64, bytes: &[u8]) {
        let (&start, region) = self
            .regions
            .range_mut(..=address)
            .next_back()
            .expect("write inside a mapped region");
        let offset = (address - start) as usize;
        region[offset..offset + bytes.len()].copy_from_slice(bytes);
    }

    fn region_of(&self, address: u64) -> Option<(u64, &Vec<u8>)> {
        let (&start, region) = self.regions.range(..=address).next_back()?;
        (address < start + region.len() as u64).then_some((start, region))
    }
}

#[cfg(test)]
impl HeapBytes for Synthetic {
    fn read_into(&self, address: u64, out: &mut [u8]) -> bool {
        let mut at = address;
        let mut done = 0usize;
        while done < out.len() {
            let Some((start, region)) = self.region_of(at) else {
                return false;
            };
            let offset = (at - start) as usize;
            let take = (region.len() - offset).min(out.len() - done);
            out[done..done + take].copy_from_slice(&region[offset..offset + take]);
            done += take;
            at += take as u64;
        }
        true
    }

    fn region_spans(&self) -> Vec<(u64, u64)> {
        self.regions
            .iter()
            .map(|(&start, bytes)| (start, bytes.len() as u64))
            .collect()
    }

    fn bytes_from(&self, address: u64) -> Option<&[u8]> {
        let (start, region) = self.region_of(address)?;
        region.get((address - start) as usize..)
    }
}

#[cfg(test)]
mod tests {
    use super::{HeapBytes, Reader, Regions};

    #[test]
    fn regions_read_across_a_seam_never_across_a_hole_and_drop_an_overlap() {
        let a = [1u8; 0x10];
        let b = [2u8; 0x10];
        let c = [3u8; 0x10];
        let overlap = [9u8; 0x10];
        // `a` and `b` touch; `c` is after a hole; `overlap` overlaps `b`.
        let regions = Regions::new(&[(0x1010, &b), (0x1000, &a), (0x1040, &c), (0x1018, &overlap)]);
        assert_eq!(
            regions.region_spans(),
            vec![(0x1000, 0x10), (0x1010, 0x10), (0x1040, 0x10)]
        );
        let mut out = [0u8; 4];
        assert!(regions.read_into(0x100e, &mut out));
        assert_eq!(out, [1, 1, 2, 2]);
        assert!(!regions.read_into(0x101e, &mut out), "into the hole");
        assert!(!regions.read_into(0x0fff, &mut out), "before the first");
        assert!(regions.read_into(0x104c, &mut out));
        assert_eq!(out, [3; 4]);
        assert!(!regions.read_into(0x104d, &mut out), "past the last");
        assert_eq!(regions.bytes_from(0x1013), Some(&b[3..]));
        assert_eq!(regions.bytes_from(0x1020), None);
        assert_eq!(regions.bytes_from(0x104f), Some(&c[0xf..]));
        assert_eq!(regions.bytes_from(0x1050), None);
        // A region reaching the end of the address space is left out.
        let edge = [0u8; 0x10];
        assert!(
            Regions::new(&[(u64::MAX - 4, &edge)])
                .region_spans()
                .is_empty()
        );
    }

    #[test]
    fn captured_is_every_byte_and_nothing_else() {
        let a = [0u8; 0x10];
        let b = [0u8; 0x10];
        let c = [0u8; 0x10];
        let regions = Regions::new(&[(0x1000, &a), (0x1010, &b), (0x1040, &c)]);
        let r = Reader::new(&regions, 8);
        assert!(r.captured(0x1000, 0x20), "across the seam");
        assert!(r.captured(0x1008, 0x18), "to the end of the second");
        assert!(!r.captured(0x1008, 0x19), "one byte into the hole");
        assert!(!r.captured(0x1020, 1), "in the hole");
        assert!(r.captured(0x1040, 0x10));
        assert!(!r.captured(0x1040, 0x11));
        assert!(r.captured(0x1020, 0), "nothing asked, nothing missing");
        assert!(!r.captured(u64::MAX, 2), "past the address space");
        assert_eq!(r.slice(0x1004, 8), Some(&a[4..12]));
        assert_eq!(r.slice(0x100c, 8), None, "one slice is one region");
    }
}
