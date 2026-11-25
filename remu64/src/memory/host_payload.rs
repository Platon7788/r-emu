//! Admission for the payload buffers owned by an eager map. Allocator
//! bookkeeping, the region index and external memory are not payload.
use super::{MemoryRegion, OwnedMemory, Permission, overlapping_starts};
use crate::{AccessKind, BudgetResource, EmulatorError, error::Result};

#[derive(Clone, Copy)]
pub(super) struct Limit {
    pub(super) ceiling: u64,
    pub(super) used: u64,
}
impl Limit {
    // A refusal reports real retained capacity, not a simulated intermediate
    // balance or the bytes that would have been allocated.
    pub(super) fn admit(self, outstanding: u64, extra: u64) -> Result<u64> {
        if let Some(total) = outstanding.checked_add(extra)
            && total <= self.ceiling
        {
            return Ok(total);
        }
        Err(EmulatorError::BudgetExhausted {
            resource: BudgetResource::HostMemory,
            limit: self.ceiling,
            spent: self.used,
        })
    }
}
#[derive(Clone, Copy)]
struct Piece {
    offset: usize,
    len: usize,
    perms: Permission,
}
struct Edit {
    pieces: [Option<Piece>; 3],
    reuse: Option<usize>,
}

impl Edit {
    /// Partition into the surviving left, middle and right runs. Reuse the
    /// original buffer for the largest run unless a shrinking unmap can
    /// afford compact copies of *all* survivors while it is still live.
    fn plan(
        r: &MemoryRegion,
        addr: u64,
        end: u64,
        rights: Option<Permission>,
        used: u64,
        limit: Limit,
    ) -> Result<(Self, u64)> {
        let len = r.data.len();
        let lo = (addr.max(r.address) - r.address) as usize;
        let hi = (end.min(r.end()) - r.address) as usize;
        let part = |offset, n, perms| {
            (n != 0).then_some(Piece {
                offset,
                len: n,
                perms,
            })
        };
        let pieces = if rights.is_some_and(|p| p.bits() == r.permissions.bits()) {
            [part(0, len, r.permissions), None, None]
        } else {
            [
                part(0, lo, r.permissions),
                rights.and_then(|p| part(lo, hi - lo, p)),
                part(hi, len - hi, r.permissions),
            ]
        };
        let kept = pieces.iter().flatten().map(|p| p.len as u64).sum::<u64>();
        let compact =
            rights.is_none() && kept < (r.data.capacity() as u64) && kept <= limit.ceiling - used;
        let reuse = if compact {
            None
        } else {
            pieces
                .iter()
                .enumerate()
                .filter_map(|(i, p)| p.map(|p| (i, p.len)))
                .max_by_key(|&(_, n)| n)
                .map(|(i, _)| i)
        };
        let copied = kept - reuse.map_or(0, |i| pieces[i].unwrap().len as u64);
        let peak = limit.admit(used, copied)?;
        let after = if reuse.is_none() {
            peak - r.data.capacity() as u64
        } else {
            peak
        };
        Ok((Self { pieces, reuse }, after))
    }
    fn apply<const PS: u64>(self, mut region: MemoryRegion, m: &mut OwnedMemory<PS>) {
        for (i, p) in self.pieces.iter().enumerate() {
            if let Some(p) = p
                && Some(i) != self.reuse
            {
                // A boxed slice converted to Vec has capacity exactly len.
                let data = Box::<[u8]>::from(&region.data[p.offset..p.offset + p.len]).into_vec();
                let address = region.address + p.offset as u64;
                m.regions.insert(
                    address,
                    MemoryRegion {
                        address,
                        data,
                        permissions: p.perms,
                    },
                );
            }
        }
        if let Some(i) = self.reuse {
            let p = self.pieces[i].unwrap();
            if p.offset != 0 {
                region.data.copy_within(p.offset..p.offset + p.len, 0);
            }
            region.data.truncate(p.len);
            region.address += p.offset as u64;
            region.permissions = p.perms;
            m.regions.insert(region.address, region);
        }
    }
}

impl<const PS: u64> OwnedMemory<PS> {
    pub(super) fn retained_payload(&self) -> u64 {
        self.payload.map_or_else(
            || {
                self.regions
                    .values()
                    .map(|r| r.data.capacity() as u64)
                    .sum()
            },
            |b| b.used,
        )
    }
    pub(super) fn configure_payload(&mut self, ceiling: Option<u64>) -> Result<()> {
        self.payload = match ceiling {
            None => None,
            Some(ceiling) => {
                let used = self.retained_payload();
                let limit = Limit { ceiling, used };
                limit.admit(used, 0)?;
                Some(limit)
            }
        };
        Ok(())
    }
    pub(super) fn edit_with_limit(
        &mut self,
        addr: u64,
        end: u64,
        rights: Option<Permission>,
        limit: Limit,
    ) -> Result<()> {
        let keys = overlapping_starts(&self.regions, addr, end);
        if keys.is_empty() {
            return Err(EmulatorError::UnmappedMemory {
                address: addr,
                size: (end - addr) as usize,
                kind: AccessKind::Write,
            });
        }
        let mut used = limit.used;
        let mut edits = Vec::with_capacity(keys.len());
        for key in keys {
            let (edit, after) = Edit::plan(&self.regions[&key], addr, end, rights, used, limit)?;
            edits.push((key, edit));
            used = after;
        }
        // Quota admission of every region completed before the first change.
        for (key, edit) in edits {
            let region = self.regions.remove(&key).expect("planned owned region");
            edit.apply(region, self);
        }
        self.payload = Some(Limit { used, ..limit });
        Ok(())
    }
}
