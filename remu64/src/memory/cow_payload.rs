//! Shared admission for COW payloads. The optional side table follows exactly
//! the overlay's ownership graph. Its maps and its per-buffer tickets are both
//! shared on fork. A ticket survives until the last retaining map releases it.
//! Unmetered overlays do not allocate a side table or touch atomic counters.
pub(super) mod cpu_undo;
use super::{
    AccessKind, CowMemory, EmulatorError, FILTER_WORDS, MemoryRegion, MemoryRegionMut, MemoryTrait,
    Permission, Result, host_payload::Limit, overlapping_starts, restate_fault,
};
use std::{
    collections::BTreeMap,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering::Relaxed},
    },
};

struct Family {
    used: AtomicU64,
    ceiling: AtomicU64,
}
pub(super) struct Ticket {
    family: Arc<Family>,
    bytes: u64,
}
impl Drop for Ticket {
    fn drop(&mut self) {
        self.family.used.fetch_sub(self.bytes, Relaxed);
    }
}
type Tickets = Arc<BTreeMap<u64, Arc<Ticket>>>;
#[derive(Clone)]
pub(super) struct Member {
    family: Arc<Family>,
    members: Arc<()>,
    tickets: Tickets,
}
impl Member {
    /// A sibling with no payload of its own yet. Unlike a clone, it must not
    /// keep the source overlay's tickets: its backing owns those tickets.
    pub(super) fn empty_layer(&self) -> Self {
        Self {
            family: Arc::clone(&self.family),
            members: Arc::clone(&self.members),
            tickets: Arc::default(),
        }
    }

    pub(super) fn used(&self) -> u64 {
        self.family.used.load(Relaxed)
    }
    pub(super) fn ceiling(&self) -> u64 {
        self.family.ceiling.load(Relaxed)
    }
    fn take(&self, bytes: usize) -> Result<Arc<Ticket>> {
        let bytes = bytes as u64;
        let mut used = self.used();
        loop {
            let total = Limit {
                used,
                ceiling: self.ceiling(),
            }
            .admit(used, bytes)?;
            match self
                .family
                .used
                .compare_exchange_weak(used, total, Relaxed, Relaxed)
            {
                Ok(_) => {
                    return Ok(Arc::new(Ticket {
                        family: self.family.clone(),
                        bytes,
                    }));
                }
                Err(actual) => used = actual,
            }
        }
    }
    pub(super) fn reset(&mut self) {
        self.tickets = Arc::default();
    }
}

// Keep payload drops ahead of ticket drops, including on unwind. Only metadata
// is saved here; old bytes aren't copied unless the operation needs to edit them.
struct Checkpoint<'a, T: MemoryTrait<PS>, const PS: u64> {
    cow: &'a mut CowMemory<T, PS>,
    saved: Option<(super::CowOverlay, Tickets, [u64; FILTER_WORDS])>,
}
impl<T: MemoryTrait<PS>, const PS: u64> Drop for Checkpoint<'_, T, PS> {
    fn drop(&mut self) {
        if let Some((map, tickets, filter)) = self.saved.take() {
            self.cow.overlay = map;
            self.cow.member.as_mut().unwrap().tickets = tickets;
            self.cow.page_filter = filter;
        }
    }
}
impl<T: MemoryTrait<PS>, const PS: u64> CowMemory<T, PS> {
    pub(super) fn configure_family(&mut self, limit: Option<u64>) -> Result<()> {
        if self.host_byte_limit() == limit {
            return Ok(());
        }
        if let Some(member) = &self.member {
            if Arc::strong_count(&member.members) != 1 {
                return Err(EmulatorError::InvalidArgument(
                    "cannot replace a shared COW family limit".into(),
                ));
            }
            if let Some(ceiling) = limit {
                let used = member.used();
                Limit { ceiling, used }.admit(used, 0)?;
                member.family.ceiling.store(ceiling, Relaxed);
            } else {
                self.member = None;
            }
            return Ok(());
        }
        let Some(ceiling) = limit else { return Ok(()) };
        if !self.overlay.is_empty()
            && (Arc::strong_count(&self.overlay) != 1
                || self.overlay.values().any(|r| Arc::strong_count(r) != 1))
        {
            return Err(EmulatorError::InvalidArgument(
                "configure the COW limit before forking a populated overlay".into(),
            ));
        }
        let used = self
            .overlay
            .values()
            .map(|r| r.data.capacity() as u64)
            .sum();
        Limit { ceiling, used }.admit(used, 0)?;
        let mut member = Member {
            family: Arc::new(Family {
                used: AtomicU64::new(0),
                ceiling: AtomicU64::new(ceiling),
            }),
            members: Arc::new(()),
            tickets: Arc::default(),
        };
        for (&key, r) in self.overlay.iter() {
            let t = member.take(r.data.capacity())?;
            Arc::make_mut(&mut member.tickets).insert(key, t);
        }
        self.member = Some(member);
        Ok(())
    }
    pub(super) fn reserve_payload(&self, n: usize) -> Result<Option<Arc<Ticket>>> {
        self.member.as_ref().map(|m| m.take(n)).transpose()
    }
    pub(super) fn put_payload(&mut self, r: MemoryRegion, t: Option<Arc<Ticket>>) {
        let key = r.address;
        self.overlay_mut().insert(key, Arc::new(r));
        if let Some(m) = &mut self.member {
            Arc::make_mut(&mut m.tickets)
                .insert(key, t.expect("metered payload requires a ticket"));
        }
    }
    fn transaction(&mut self, op: impl FnOnce(&mut Self) -> Result<()>) -> Result<()> {
        let saved = Some((
            self.overlay.clone(),
            self.member.as_ref().unwrap().tickets.clone(),
            self.page_filter,
        ));
        let mut c = Checkpoint { cow: self, saved };
        let result = op(c.cow);
        if result.is_ok() {
            c.saved = None;
        }
        result
    }
    fn key_at(&self, at: u64) -> Option<u64> {
        self.overlay
            .range(..=at)
            .next_back()
            .and_then(|(&k, r)| r.contains(at).then_some(k))
    }
    pub(super) fn unique_view(&mut self, at: u64) -> Option<MemoryRegionMut<'_>> {
        let key = self.key_at(at)?;
        Some(Arc::get_mut(Arc::get_mut(&mut self.overlay)?.get_mut(&key)?)?.as_mut())
    }
    fn mutable_payload(&mut self, key: u64) -> Result<&mut MemoryRegion> {
        if Arc::strong_count(&self.overlay) != 1 || Arc::strong_count(&self.overlay[&key]) != 1 {
            let src = &self.overlay[&key];
            let ticket = self.reserve_payload(src.data.len())?;
            let copy = MemoryRegion {
                address: key,
                permissions: src.permissions,
                data: Box::<[u8]>::from(src.data.as_slice()).into_vec(),
            };
            self.put_payload(copy, ticket);
        }
        Ok(Arc::get_mut(self.overlay_mut().get_mut(&key).unwrap()).expect("private COW region"))
    }
    /// Preflight an already materialized span. A private buffer cannot acquire
    /// a second owner while this member holds the only map and &mut self.
    fn private_span(
        &self,
        at: u64,
        end: u64,
        whole_regions: bool,
        guest_write: bool,
    ) -> Result<bool> {
        if Arc::strong_count(&self.overlay) != 1 {
            return Ok(false);
        }
        let mut pos = at;
        while pos < end {
            let Some(key) = self.key_at(pos) else {
                return Ok(false);
            };
            let r = &self.overlay[&key];
            if Arc::strong_count(r) != 1 || (whole_regions && (key != pos || r.end() > end)) {
                return Ok(false);
            }
            if guest_write && !r.permissions.contains(Permission::WRITE) {
                return Err(EmulatorError::PermissionDenied {
                    address: pos,
                    size: (end - pos) as usize,
                    kind: AccessKind::Write,
                });
            }
            pos = r.end().min(end);
        }
        Ok(true)
    }
    pub(super) fn limited_write(
        &mut self,
        at: u64,
        end: u64,
        len: usize,
        code: bool,
        fill: impl Fn(usize, &mut [u8]),
    ) -> Result<()> {
        if len == 0 {
            return Ok(());
        }
        // The in-region case cannot suffer a later-page refusal. Do not hold
        // a snapshot that would force a copy of an otherwise unique buffer.
        if let Some(key) = self.key_at(at)
            && self.overlay[&key].end() >= end
        {
            let r = &self.overlay[&key];
            if !code && !r.permissions.contains(Permission::WRITE) {
                return Err(EmulatorError::PermissionDenied {
                    address: at,
                    size: len,
                    kind: AccessKind::Write,
                });
            }
            let offset = (at - key) as usize;
            fill(
                0,
                &mut self.mutable_payload(key)?.data[offset..offset + len],
            );
            return Ok(());
        }
        if self.private_span(at, end, false, !code)? {
            let mut pos = at;
            while pos < end {
                let region = self.unique_view(pos).expect("preflighted private span");
                let next = region.end().min(end);
                fill(
                    (pos - at) as usize,
                    &mut region.data
                        [(pos - region.address) as usize..(next - region.address) as usize],
                );
                pos = next;
            }
            return Ok(());
        }
        self.transaction(|cow| {
            let mut pos = at;
            while pos < end {
                // Without an overlay, an advancing permission proof can refuse
                // this byte without allocating a page. Never grant a write from
                // a hint: the copy must obtain bytes and rights together. Host
                // code writes intentionally bypass the guest WRITE permission.
                let key = if let Some(key) = cow.key_at(pos) {
                    Some(key)
                } else {
                    match cow.base.permission_span(pos) {
                        super::PermissionSpan::Unmapped { end: stop } if stop > pos => None,
                        super::PermissionSpan::Mapped {
                            end: stop,
                            permissions,
                        } if stop > pos && !code && !permissions.contains(Permission::WRITE) => {
                            return Err(EmulatorError::PermissionDenied {
                                address: pos,
                                size: (end - pos) as usize,
                                kind: AccessKind::Write,
                            });
                        }
                        _ => {
                            cow.copy_page(pos)
                                .map_err(|e| restate_fault(e, pos, end, AccessKind::Write))?;
                            cow.key_at(pos)
                        }
                    }
                };
                let Some(key) = key else {
                    return Err(EmulatorError::UnmappedMemory {
                        address: pos,
                        size: (end - pos) as usize,
                        kind: AccessKind::Write,
                    });
                };
                let r = &cow.overlay[&key];
                if !code && !r.permissions.contains(Permission::WRITE) {
                    return Err(EmulatorError::PermissionDenied {
                        address: pos,
                        size: (end - pos) as usize,
                        kind: AccessKind::Write,
                    });
                }
                let next = r.end().min(end);
                fill(
                    (pos - at) as usize,
                    &mut cow.mutable_payload(key)?.data
                        [(pos - key) as usize..(next - key) as usize],
                );
                pos = next;
            }
            Ok(())
        })
    }
    pub(super) fn limited_edit(
        &mut self,
        at: u64,
        end: u64,
        rights: Option<Permission>,
    ) -> Result<()> {
        if let Some(p) = rights
            && self.private_span(at, end, true, false)?
        {
            let mut pos = at;
            while pos < end {
                let r = self.mutable_payload(pos)?;
                r.permissions = p;
                pos = r.end();
            }
            return Ok(());
        }
        self.transaction(|cow| {
            if rights.is_some() {
                cow.ensure_overlay_covers_base(at, end)?;
            }
            let keys = overlapping_starts(&cow.overlay, at, end);
            if keys.is_empty() {
                return Err(EmulatorError::UnmappedMemory {
                    address: at,
                    size: (end - at) as usize,
                    kind: AccessKind::Write,
                });
            }
            for key in keys {
                let old = &cow.overlay[&key];
                let stop = old.end();
                let p = old.permissions;
                if rights.is_some_and(|q| q.bits() == p.bits()) {
                    continue;
                }
                let lo = at.max(key);
                let hi = end.min(stop);
                if let Some(q) = rights
                    && lo == key
                    && hi == stop
                {
                    cow.mutable_payload(key)?.permissions = q;
                    continue;
                }
                let old_ticket = Arc::make_mut(&mut cow.member.as_mut().unwrap().tickets)
                    .remove(&key)
                    .unwrap();
                let old = cow.overlay_mut().remove(&key).unwrap();
                for (start, finish, perms) in
                    [(key, lo, Some(p)), (lo, hi, rights), (hi, stop, Some(p))]
                {
                    if let Some(permissions) = perms
                        && start < finish
                    {
                        let ticket = cow.reserve_payload((finish - start) as usize)?;
                        let data = Box::<[u8]>::from(
                            &old.data[(start - key) as usize..(finish - key) as usize],
                        )
                        .into_vec();
                        cow.put_payload(
                            MemoryRegion {
                                address: start,
                                data,
                                permissions,
                            },
                            ticket,
                        );
                    }
                }
                drop(old);
                drop(old_ticket);
            }
            Ok(())
        })
    }
}

#[cfg(test)]
#[path = "../../tests/cow_payload/store_faults.rs"]
mod store_fault_tests;
