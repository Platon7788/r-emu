//! CPU-local undo for one decoded scalar instruction or one REP element. It
//! deliberately doesn't fork the whole overlay: doing so would turn a private
//! in-place store at a full quota into a spurious allocation failure.
use super::*;
use crate::memory::region_end;

pub(crate) trait StoreTarget {
    fn cpu_write(&mut self, at: u64, bytes: &[u8], journal: &mut Journal) -> Result<()>;
    fn restore(&mut self, journal: &mut Journal);
}
/// Opaque engine/backing handshake; callers cannot construct or apply an undo
/// record to another backing. A transparent provider may forward this view.
#[doc(hidden)]
pub struct CpuStoreSurface<'a>(pub(crate) &'a mut dyn StoreTarget);

enum PreviousBytes {
    Word([u8; 32], u8),
    Block(Box<[u8]>),
}
impl PreviousBytes {
    fn new(b: &[u8]) -> Self {
        if b.len() <= 32 {
            let mut buf = [0; 32];
            buf[..b.len()].copy_from_slice(b);
            Self::Word(buf, b.len() as u8)
        } else {
            Self::Block(b.into())
        }
    }
    fn bytes(&self) -> &[u8] {
        match self {
            Self::Word(b, n) => &b[..*n as usize],
            Self::Block(b) => b,
        }
    }
}
enum Entry {
    // Data before tickets: a live buffer never becomes uncharged on drop.
    Replaced(u64, Arc<MemoryRegion>, Arc<Ticket>),
    Private(u64, u64, PreviousBytes),
    NewPage(u64, u64),
    WriteWatch(Arc<crate::memory::write_watch::Page>),
}
#[derive(Default)]
pub(crate) struct Journal {
    entries: Vec<Entry>,
}
impl Journal {
    pub(crate) fn clear(&mut self) {
        self.entries.clear();
    }
}
struct AtomicWrite<'a, T: MemoryTrait<PS>, const PS: u64> {
    memory: &'a mut CowMemory<T, PS>,
    journal: Journal,
}

impl<T: MemoryTrait<PS>, const PS: u64> Drop for AtomicWrite<'_, T, PS> {
    fn drop(&mut self) {
        self.memory.restore(&mut self.journal);
    }
}

impl<T: MemoryTrait<PS>, const PS: u64> CowMemory<T, PS> {
    /// Store a contiguous buffer without exposing part of it on a write
    /// failure. With a payload limit, a refused write also restores the
    /// previously retained pages and write-watch state.
    ///
    /// This is useful for constructing a frame across pages. It retains
    /// preimages only for affected chunks instead of cloning private
    /// payload merely to stage a mixed private/base-backed write.
    pub fn write_atomic(&mut self, at: u64, bytes: &[u8]) -> Result<()> {
        let end = region_end(at, bytes.len(), "write")?;
        if bytes.is_empty()
            || self.member.is_none()
            || self
                .key_at(at)
                .is_some_and(|key| self.overlay[&key].end() >= end)
        {
            return self.write(at, bytes);
        }

        let mut batch = AtomicWrite {
            memory: self,
            journal: Journal::default(),
        };
        let mut pos = at;
        while pos < end {
            // A present chunk uses at most one overlay region. A missing
            // chunk can materialize only its own base page and therefore
            // cannot force a copy of a different, already private chunk.
            let next = batch
                .memory
                .key_at(pos)
                .map_or_else(
                    || pos.saturating_add(PS - (pos & (PS - 1))),
                    |key| batch.memory.overlay[&key].end(),
                )
                .min(end);
            batch.memory.cpu_write(
                pos,
                &bytes[(pos - at) as usize..(next - at) as usize],
                &mut batch.journal,
            )?;
            pos = next;
        }
        batch.journal.clear();
        Ok(())
    }
}

impl<T: MemoryTrait<PS>, const PS: u64> StoreTarget for CowMemory<T, PS> {
    fn cpu_write(&mut self, at: u64, bytes: &[u8], j: &mut Journal) -> Result<()> {
        let end = region_end(at, bytes.len(), "write")?;
        if bytes.is_empty() {
            return Ok(());
        }
        let mark = j.entries.len();
        if let Some(p) = self
            .write_watch
            .as_ref()
            .filter(|p| p.overlap(at, end).is_some())
        {
            j.entries.push(Entry::WriteWatch(Arc::clone(p)));
        }
        // Match limited_write: its mixed, multi-run transaction holds the old
        // map while editing, even for initially unique, overlapping runs.
        let one = self
            .key_at(at)
            .is_some_and(|k| self.overlay[&k].end() >= end);
        let will_fork = !one && !self.private_span(at, end, false, false)?;
        let mut pos = at;
        while pos < end {
            if let Some(key) = self.key_at(pos) {
                let r = &self.overlay[&key];
                let next = r.end().min(end);
                if will_fork || Arc::strong_count(&self.overlay) != 1 || Arc::strong_count(r) != 1 {
                    j.entries.push(Entry::Replaced(
                        key,
                        r.clone(),
                        self.member.as_ref().unwrap().tickets[&key].clone(),
                    ));
                } else {
                    j.entries.push(Entry::Private(
                        key,
                        pos,
                        PreviousBytes::new(&r.data[(pos - key) as usize..(next - key) as usize]),
                    ));
                }
                pos = next;
            } else {
                let page = pos & !(PS - 1);
                let stop = page.saturating_add(PS);
                if !self.overlay_has_page(page, stop) {
                    j.entries.push(Entry::NewPage(
                        page,
                        self.page_filter[self.bloom_hash(page) / 64],
                    ));
                } else {
                    // An already materialized page has a real hole here. The ordinary
                    // writer will refuse and publishes no part of this operation.
                    break;
                }
                pos = stop.min(end);
            }
        }
        let result = self.write(at, bytes);
        if result.is_err() {
            j.entries.truncate(mark);
        }
        result
    }
    fn restore(&mut self, j: &mut Journal) {
        for entry in j.entries.drain(..).rev() {
            match entry {
                Entry::Replaced(key, old, ticket) => {
                    self.overlay_mut().insert(key, old);
                    Arc::make_mut(&mut self.member.as_mut().unwrap().tickets).insert(key, ticket);
                }
                Entry::Private(key, pos, b) => {
                    let r = Arc::get_mut(
                        self.overlay_mut()
                            .get_mut(&key)
                            .expect("original CPU store region"),
                    )
                    .expect("exclusive CPU store preimage");
                    let start = (pos - key) as usize;
                    let bytes = b.bytes();
                    r.data[start..start + bytes.len()].copy_from_slice(bytes);
                }
                Entry::WriteWatch(old) => self.write_watch = Some(old),
                Entry::NewPage(page, word) => {
                    let end = page.saturating_add(PS);
                    while let Some((&k, _)) = self.overlay.range(page..end).next() {
                        self.overlay_mut().remove(&k);
                        Arc::make_mut(&mut self.member.as_mut().unwrap().tickets).remove(&k);
                    }
                    let i = self.bloom_hash(page) / 64;
                    self.page_filter[i] = word;
                }
            }
        }
    }
}
