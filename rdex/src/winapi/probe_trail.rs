//! What one `rdex::emulate` run wrote, byte by byte.
//!
//! Guest stores and the API layer's bulk writes are noted as they happen.
//! Every other write of the API layer is found by comparing memory with what
//! the run started from, so a handler cannot write a changed byte unseen.
#![cfg_attr(
    not(feature = "emulate"),
    expect(dead_code, reason = "only the emulate feature keeps a trail")
)]

use crate::cancel::Stride;
use crate::process_trait::VmMemory;
use remu64::CowMemory;
use remu64::memory::{MemoryTrait, PermissionSpan};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

/// Who wrote a range last.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Author {
    /// The guest's own instructions.
    Guest,
    /// The API layer, answering a call or delivering an exception.
    Api,
}

/// Adjacent written bytes of one author.
pub(crate) struct Run {
    pub va: u64,
    pub bytes: Vec<u8>,
    pub by: Author,
    pub freed: bool,
    pub rewritten: bool,
}

/// Who wrote something last.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Writer {
    pub step: u64,
    /// Which element of a REP instruction; 0 for any other.
    pub element: u64,
    pub api: bool,
}

/// The last writer of every byte of one range.
pub(crate) struct Writers {
    start: u64,
    bytes: Vec<u8>,
    pub by: Vec<Option<Writer>>,
}

impl Writers {
    pub fn new(memory: &CowMemory<VmMemory>, start: u64, size: usize) -> Self {
        let mut bytes = vec![0; size];
        read_any(memory, start, &mut bytes);
        Self {
            start,
            bytes,
            by: vec![None; size],
        }
    }

    pub fn wrote(&mut self, address: u64, new: &[u8], writer: Writer) {
        for (n, byte) in new.iter().enumerate() {
            let at = address.wrapping_add(n as u64).wrapping_sub(self.start);
            if let Some(slot) = usize::try_from(at).ok().and_then(|at| self.by.get_mut(at)) {
                *slot = Some(writer);
                self.bytes[at as usize] = *byte;
            }
        }
    }

    /// The API layer ran during `step`: what differs now is its work.
    pub fn sync(&mut self, memory: &CowMemory<VmMemory>, step: u64) {
        let mut now = vec![0; self.bytes.len()];
        read_any(memory, self.start, &mut now);
        for ((old, new), by) in self.bytes.iter_mut().zip(now).zip(&mut self.by) {
            if *old != new {
                *old = new;
                *by = Some(Writer {
                    step,
                    element: 0,
                    api: true,
                });
            }
        }
    }
}

/// What a listed range costs beyond its bytes, so single-byte ranges cannot
/// outgrow the caller's limit.
const RUN_COST: usize = 64;
const PAGE: usize = 0x1000;

const GUEST: u8 = 1;
const API: u8 = 2;
const TWICE: u8 = 4;

struct Page {
    /// What the page holds if every write to it was noted.
    bytes: [u8; PAGE],
    /// The last noted author of each byte, and whether it was written before.
    marks: [u8; PAGE],
}

/// Bytes a run wrote: a bit for each, by page.
#[derive(Clone, Default)]
pub(crate) struct WrittenBytes(BTreeMap<u64, [u64; PAGE / 64]>);

impl WrittenBytes {
    /// Whether any of `size` bytes at `address` is one of them.
    pub fn any(&self, address: u64, size: usize) -> bool {
        (0..size as u64).any(|n| {
            let va = address.wrapping_add(n);
            let at = va as usize & (PAGE - 1);
            let page = self.0.get(&(va & !(PAGE as u64 - 1)));
            page.is_some_and(|page| page[at / 64] >> (at % 64) & 1 != 0)
        })
    }
}

pub(crate) struct Trail {
    before: CowMemory<VmMemory>,
    pages: BTreeMap<u64, Box<Page>>,
    /// Addresses a range may not cross: where one region ends and another starts.
    cuts: BTreeSet<u64>,
    runs: Vec<Run>,
    room: usize,
    /// Written bytes `room` had no place for.
    pub cut: u64,
    /// Heap bytes given back by the API call in progress, still intact: pieces
    /// of one page each.
    pub freed: VecDeque<(u64, u64)>,
    /// Kept when somebody asked where a range's bytes came from.
    pub writers: Option<Writers>,
}

/// The page at `va` whatever its protection; unmapped bytes are zero.
fn page_at(memory: &CowMemory<VmMemory>, va: u64) -> [u8; PAGE] {
    let mut page = [0; PAGE];
    read_any(memory, va, &mut page);
    page
}

/// `size` bytes from the page-aligned `va`, whatever their protection. `None`
/// when cancelled.
pub(crate) fn bytes_at(
    memory: &CowMemory<VmMemory>,
    va: u64,
    size: u64,
    stride: &mut Stride<'_, '_>,
) -> Option<Vec<u8>> {
    let mut bytes = Vec::new();
    for (start, end) in pieces(va, va + size) {
        if stride.tick() {
            return None;
        }
        bytes.extend_from_slice(&page_at(memory, start)[..(end - start) as usize]);
    }
    Some(bytes)
}

/// `[start, end)` in pieces of one page each.
pub(super) fn pieces(start: u64, end: u64) -> impl Iterator<Item = (u64, u64)> {
    let page = |va: u64| (va & !(PAGE as u64 - 1)) + PAGE as u64;
    std::iter::successors(Some(start), move |&at| Some(page(at)))
        .take_while(move |&at| at < end)
        .map(move |at| (at, end.min(page(at))))
}

/// Read `out.len()` bytes whatever their protection; unmapped bytes are zero.
pub(crate) fn read_any(memory: &CowMemory<VmMemory>, va: u64, out: &mut [u8]) {
    let mut at = 0;
    while at < out.len() {
        let address = va.wrapping_add(at as u64);
        let rest = &mut out[at..];
        // The run's own copy of a page answers even when it is not readable.
        let region = memory.find_region(address);
        at += if let Some(region) = region {
            let from = region.offset(address);
            let length = rest.len().min(region.size() - from);
            rest[..length].copy_from_slice(&region.data[from..from + length]);
            length
        } else {
            let length = rest.len().min(PAGE - (address as usize & (PAGE - 1)));
            if let PermissionSpan::Unmapped { end } = memory.permission_span(address) {
                let length = length.min(end.saturating_sub(address).max(1) as usize);
                rest[..length].fill(0);
                length
            } else if memory.read(address, &mut rest[..length]).is_ok() {
                length
            } else {
                rest[0] = memory.read_u8(address).unwrap_or(0);
                1
            }
        };
    }
}

impl Trail {
    /// What is left of the room it was given.
    pub fn room(&self) -> usize {
        self.room
    }

    pub fn new(before: CowMemory<VmMemory>, cuts: BTreeSet<u64>, room: usize) -> Self {
        Self {
            before,
            pages: BTreeMap::new(),
            cuts,
            runs: Vec::new(),
            room,
            cut: 0,
            freed: VecDeque::new(),
            writers: None,
        }
    }

    fn page(&mut self, va: u64) -> &mut Page {
        self.pages.entry(va).or_insert_with(|| {
            Box::new(Page {
                bytes: page_at(&self.before, va),
                marks: [0; PAGE],
            })
        })
    }

    /// `new` was written at `address` over `old`.
    pub fn wrote(&mut self, address: u64, old: &[u8], new: &[u8], by: Writer) {
        if let Some(writers) = &mut self.writers {
            writers.wrote(address, new, by);
        }
        let mark = if by.api { API } else { GUEST };
        let mut done = 0;
        while done < new.len() {
            let va = address.wrapping_add(done as u64);
            let from = va as usize & (PAGE - 1);
            let length = (new.len() - done).min(PAGE - from);
            let page = self.page(va - from as u64);
            for at in 0..length {
                let (byte, marks) = (&mut page.bytes[from + at], &mut page.marks[from + at]);
                // A byte that is not what was noted was written unnoted.
                let before = *marks != 0 || old[done + at] != *byte;
                *marks = mark | if before { TWICE } else { 0 };
                *byte = new[done + at];
            }
            done += length;
        }
    }

    /// Add the bytes that were seen written to `to`.
    pub fn add_written(&self, to: &mut WrittenBytes) {
        for (va, page) in &self.pages {
            let written = |at: &usize| page.marks[*at] != 0;
            for at in (0..PAGE).filter(written) {
                to.0.entry(*va).or_insert([0; PAGE / 64])[at / 64] |= 1 << (at % 64);
            }
        }
    }

    /// Whether any of `size` bytes at `address` was seen written.
    pub fn is_written(&self, address: u64, size: usize) -> bool {
        (0..size as u64).any(|n| {
            let va = address.wrapping_add(n);
            let page = self.pages.get(&(va & !(PAGE as u64 - 1)));
            page.is_some_and(|page| page.marks[va as usize & (PAGE - 1)] != 0)
        })
    }

    /// `[start, end)` of one page is given back: keep what the run wrote there.
    pub fn take(&mut self, memory: &CowMemory<VmMemory>, start: u64, end: u64) {
        let va = start & !(PAGE as u64 - 1);
        let now = page_at(memory, va);
        if self.compare(va, &now, start, end, true) {
            self.forget(memory, start, end);
        }
    }

    /// Start `[start, end)` of one page over: its owner has written nothing yet.
    pub fn forget(&mut self, memory: &CowMemory<VmMemory>, start: u64, end: u64) {
        let va = start & !(PAGE as u64 - 1);
        let now = page_at(memory, va);
        let range = (start - va) as usize..(end - va) as usize;
        let page = self.page(va);
        page.bytes[range.clone()].copy_from_slice(&now[range.clone()]);
        page.marks[range].fill(0);
    }

    /// The page is gone; one mapped there later starts as zeros. Only pages
    /// mapped by the run can go, so `before` has none here.
    pub fn unmapped(&mut self, va: u64) {
        self.pages.remove(&va);
    }

    /// List what the run wrote in `[start, end)` of the page at `va`, which
    /// holds `now`. `false` when it never touched the page.
    fn compare(&mut self, va: u64, now: &[u8; PAGE], start: u64, end: u64, freed: bool) -> bool {
        let untouched;
        let (bytes, marks) = match self.pages.get(&va) {
            Some(page) => (&page.bytes, &page.marks),
            None => {
                untouched = page_at(&self.before, va);
                if untouched == *now {
                    return false;
                }
                (&untouched, &[0; PAGE])
            }
        };
        // Two neighbouring heap blocks are two ranges.
        let mut join = start == va;
        for at in (start - va) as usize..(end - va) as usize {
            let noted = now[at] == bytes[at];
            if noted && marks[at] == 0 {
                continue;
            }
            let by = if noted && marks[at] & GUEST != 0 {
                Author::Guest
            } else {
                Author::Api
            };
            let rewritten = marks[at] & TWICE != 0 || (!noted && marks[at] != 0);
            let address = va + at as u64;
            let last = self.runs.last_mut().filter(|last| {
                join && last.by == by
                    && last.freed == freed
                    && last.va + last.bytes.len() as u64 == address
                    && !self.cuts.contains(&address)
            });
            join = true;
            let cost = if last.is_some() { 1 } else { 1 + RUN_COST };
            let Some(room) = self.room.checked_sub(cost) else {
                self.cut += 1;
                continue;
            };
            self.room = room;
            match last {
                Some(last) => {
                    last.bytes.push(now[at]);
                    last.rewritten |= rewritten;
                }
                None => self.runs.push(Run {
                    va: address,
                    bytes: vec![now[at]],
                    by,
                    freed,
                    rewritten,
                }),
            }
        }
        true
    }

    /// Everything the run wrote: first what it gave back, in order, then what
    /// `memory` still holds, by address. `None` when cancelled.
    pub fn finish(
        &mut self,
        memory: &CowMemory<VmMemory>,
        stride: &mut Stride<'_, '_>,
    ) -> Option<Vec<Run>> {
        while let Some((start, end)) = self.freed.pop_front() {
            if stride.tick() {
                return None;
            }
            self.take(memory, start, end);
        }
        let mut next = 0;
        for region in memory.overlay_regions() {
            let first = region.address & !(PAGE as u64 - 1);
            for va in (first.max(next)..region.end()).step_by(PAGE) {
                if stride.tick() {
                    return None;
                }
                self.compare(va, &page_at(memory, va), va, va + PAGE as u64, false);
                next = va + PAGE as u64;
            }
        }
        Some(std::mem::take(&mut self.runs))
    }
}
