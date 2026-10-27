//! Immutable decode facts and a reused address map, independent of round memo
//! charging. A fact is 16 bytes, versus iced's full Instruction. Invalid decodes
//! have len=0, so they take the same entry without an Option discriminant.
use super::*;
use std::hash::{BuildHasherDefault, Hasher};
#[derive(Default)]
pub(super) struct RvaHasher(usize);
impl Hasher for RvaHasher {
    fn finish(&self) -> u64 {
        self.0 as u64
    }
    fn write(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.write_u32(u32::from(b));
        }
    }
    fn write_u32(&mut self, n: u32) {
        self.0 = (self.0.rotate_left(5) ^ n as usize).wrapping_mul(0x517cc1b727220a95u64 as usize);
    }
}
pub(super) type AddressMap<T> = HashMap<u32, T, BuildHasherDefault<RvaHasher>>;
/// Immediate and displacement offsets and sizes, a nibble each: an offset
/// lies inside a 15-byte instruction and a size is 0, 1, 2, 4 or 8.
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub(super) struct Offsets(u16);
impl Offsets {
    pub fn new(im: usize, ims: usize, dis: usize, diss: usize) -> Self {
        debug_assert!(im < 16 && ims < 16 && dis < 16 && diss < 16);
        Self((im | ims << 4 | dis << 8 | diss << 12) as u16)
    }
    pub fn immediate_offset(self) -> usize {
        usize::from(self.0 & 15)
    }
    pub fn immediate_size(self) -> usize {
        usize::from(self.0 >> 4 & 15)
    }
    pub fn displacement_offset(self) -> usize {
        usize::from(self.0 >> 8 & 15)
    }
    pub fn displacement_size(self) -> usize {
        usize::from(self.0 >> 12)
    }
}
/// The consumed decode facts. Addresses are kept as the image-relative values
/// every reader computes from them (`checked_sub(base)` then `u32`), with a
/// validity bit, rather than as 64-bit virtual addresses.
///
/// `verdict` is not a decode fact: it carries the decode cache's immutable
/// per-address verdict bits in the entry's spare byte, so one 16-byte entry
/// answers a visit. Equality compares the decode facts only.
#[derive(Clone, Copy, Debug)]
pub(super) struct Facts {
    near: u32,
    memory: u32,
    flags: u16,
    len: u8,
    flow: FlowControl,
    offsets: Offsets,
    verdict: u8,
}
impl PartialEq for Facts {
    fn eq(&self, other: &Self) -> bool {
        (
            self.near,
            self.memory,
            self.flags,
            self.len,
            self.flow,
            self.offsets,
        ) == (
            other.near,
            other.memory,
            other.flags,
            other.len,
            other.flow,
            other.offsets,
        )
    }
}
impl Eq for Facts {}
const NEAR: usize = 11;
const MEMORY: usize = 12;
const FS_ZERO: usize = 13;
impl Facts {
    pub fn invalid() -> Self {
        Self {
            near: 0,
            memory: 0,
            flags: 0,
            len: 0,
            flow: FlowControl::Next,
            offsets: Offsets::default(),
            verdict: 0,
        }
    }
    pub fn from_raw(i: Instruction, o: ConstantOffsets, base: u64) -> Self {
        let rva = |va: u64| va.checked_sub(base).and_then(|n| u32::try_from(n).ok());
        let near_kind = matches!(i.op0_kind(), OpKind::NearBranch16 | OpKind::NearBranch32);
        let near = near_kind.then(|| rva(i.near_branch_target())).flatten();
        let memory = rva(i.memory_displacement64());
        let mut flags = 0;
        for (bit, value) in [
            near_kind,
            i.op0_kind() == OpKind::Memory,
            i.mnemonic() == Mnemonic::Jmp,
            i.mnemonic() == Mnemonic::Push,
            i.mnemonic() == Mnemonic::Mov,
            i.mnemonic() == Mnemonic::Hlt,
            i.segment_prefix() == Register::FS,
            i.op0_register() == Register::EAX,
            i.memory_base() == Register::None,
            i.memory_index() == Register::None,
            i.memory_index_scale() == 4,
            near.is_some(),
            memory.is_some(),
            i.segment_prefix() == Register::FS && i.memory_displacement64() == 0,
        ]
        .into_iter()
        .enumerate()
        {
            flags |= u16::from(value) << bit;
        }
        Self {
            near: near.unwrap_or(0),
            memory: memory.unwrap_or(0),
            flags,
            len: i.len() as u8,
            flow: i.flow_control(),
            offsets: Offsets::new(
                o.immediate_offset(),
                o.immediate_size(),
                o.displacement_offset(),
                o.displacement_size(),
            ),
            verdict: 0,
        }
    }
    fn flag(self, n: usize) -> bool {
        self.flags & (1 << n) != 0
    }
    pub fn result(self) -> Option<(Self, Offsets)> {
        (self.len != 0).then_some((self, self.offsets))
    }
    pub fn len(self) -> usize {
        self.len as usize
    }
    pub fn flow_control(self) -> FlowControl {
        self.flow
    }
    /// A near branch's target RVA, when the target lies above the base and
    /// fits 32 bits.
    pub fn near(self) -> Option<u32> {
        self.flag(NEAR).then_some(self.near)
    }
    /// The memory displacement as an RVA, under the same rule.
    pub fn memory_rva(self) -> Option<u32> {
        self.flag(MEMORY).then_some(self.memory)
    }
    /// An `FS:[0]` operand: FS segment and a zero 64-bit displacement.
    pub fn fs_zero(self) -> bool {
        self.flag(FS_ZERO)
    }
    pub fn op0_kind(self) -> OpKind {
        if self.flag(0) {
            OpKind::NearBranch32
        } else if self.flag(1) {
            OpKind::Memory
        } else {
            OpKind::Register
        }
    }
    pub fn mnemonic(self) -> Mnemonic {
        if self.flag(2) {
            Mnemonic::Jmp
        } else if self.flag(3) {
            Mnemonic::Push
        } else if self.flag(4) {
            Mnemonic::Mov
        } else if self.flag(5) {
            Mnemonic::Hlt
        } else {
            Mnemonic::INVALID
        }
    }
    pub fn op0_register(self) -> Register {
        if self.flag(7) {
            Register::EAX
        } else {
            Register::None
        }
    }
    pub fn memory_base(self) -> Register {
        if self.flag(8) {
            Register::None
        } else {
            Register::EAX
        }
    }
    pub fn memory_index(self) -> Register {
        if self.flag(9) {
            Register::None
        } else {
            Register::EAX
        }
    }
    pub fn memory_index_scale(self) -> u32 {
        if self.flag(10) { 4 } else { 1 }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn compact_size_and_consumed_fields() {
        assert_eq!(std::mem::size_of::<Facts>(), 16);
        assert_eq!(std::mem::size_of::<Visit>(), 16);
        let base = 0x40_0000u64;
        for bytes in [
            vec![0xe8, 1, 0, 0, 0],
            vec![0xff, 0x24, 0x85, 0, 0x20, 0x40, 0],
            vec![0x64, 0xa1, 0, 0, 0, 0],
            vec![0xb8, 1, 2, 3, 4],
            vec![0x68, 1, 2, 3, 4],
            vec![0xf4],
            vec![0xff, 0x25, 0x10, 0, 0x40, 0],
        ] {
            let mut d = Decoder::with_ip(32, &bytes, 0x401000, DecoderOptions::NONE);
            let i = d.decode();
            let o = d.get_constant_offsets(&i);
            let f = Facts::from_raw(i, o, base);
            let rva = |va: u64| va.checked_sub(base).and_then(|n| u32::try_from(n).ok());
            assert_eq!(f.len(), i.len());
            assert_eq!(f.flow_control(), i.flow_control());
            assert_eq!(f.offsets.immediate_offset(), o.immediate_offset());
            assert_eq!(f.offsets.displacement_size(), o.displacement_size());
            assert_eq!(f.memory_rva(), rva(i.memory_displacement64()));
            assert_eq!(
                f.near(),
                matches!(i.op0_kind(), OpKind::NearBranch16 | OpKind::NearBranch32)
                    .then(|| rva(i.near_branch_target()))
                    .flatten()
            );
            assert_eq!(
                f.fs_zero(),
                i.segment_prefix() == Register::FS && i.memory_displacement64() == 0
            );
        }
    }
    /// Review L9: a tiny image does not allocate a whole entry chunk, and
    /// ids past the first chunk still address their own entries.
    #[test]
    fn the_first_entry_chunk_grows_from_a_small_capacity() {
        let mut decoded = Decoded::default();
        decoded.id(0x1000);
        assert!(decoded.chunks[0].capacity() <= FIRST_CHUNK);
        let facts = |n: usize| {
            let mut f = Facts::invalid();
            f.near = n as u32;
            f
        };
        for at in 0..(CHUNK as u32 + 100) {
            let id = decoded.id(0x10_0000 + at);
            decoded.store(id, facts(id));
        }
        assert_eq!(decoded.chunks[0].capacity(), CHUNK);
        for at in (0..(CHUNK as u32 + 100)).step_by(997) {
            let id = decoded.id(0x10_0000 + at);
            assert_eq!(decoded.known(id).map(|f| f.near), Some(id as u32));
        }
    }
    /// L2r: strong-start marks answer a window across a page edge, report
    /// a mark's first setting once, and clear together.
    #[test]
    fn strong_marks_answer_windows_across_pages() {
        let mut decoded = Decoded::default();
        for at in [0x10fe, 0x1100, 0x1102, 0x113f, 0x1140] {
            assert!(decoded.mark_strong(at).1);
        }
        assert!(!decoded.mark_strong(0x1100).1);
        decoded.id(0x5000);
        assert_eq!(
            decoded.strong_window(0x10f8, 0x1108),
            1 << 6 | 1 << 8 | 1 << 10
        );
        assert_eq!(decoded.strong_window(0x1130, 0x1150), 1 << 15 | 1 << 16);
        assert_eq!(decoded.strong_window(0x2000, 0x2010), 0, "no page there");
        decoded.clear_strong();
        assert_eq!(decoded.strong_window(0x10f8, 0x1108), 0);
    }
    /// L3s: a walk's visit table starts empty for every walk, keeps the
    /// dominance masks and geometry rows of its own visits across growth,
    /// and a memo bit lives for one round.
    #[test]
    fn walk_visits_are_per_walk_and_memo_bits_per_round() {
        let mut walked = Walked::default();
        walked.begin();
        let mut slots = Vec::new();
        for id in 0..1000usize {
            let (fresh, slot) = walked.visit(id * 7, 1, 1).expect("first visit");
            assert!(fresh);
            slots.push(slot);
        }
        for id in 0..1000usize {
            assert_eq!(walked.visit(id * 7, 1, 2), None, "dominated");
            let (fresh, slot) = walked.visit(id * 7, 4, 4).expect("not dominated");
            assert!(!fresh);
            walked.set_geometry(slot, id);
        }
        for id in 0..1000usize {
            let (_, slot) = walked.visit(id * 7, 8, 8).expect("new path");
            assert_eq!(walked.geometry(slot), id as u32);
        }
        walked.begin();
        let (fresh, slot) = walked.visit(7, 1, 1).expect("a new walk");
        assert!(fresh && walked.geometry(slot) == u32::MAX);
        let mut decoded = Decoded::default();
        let ids: Vec<_> = (0..200).map(|n| decoded.id(0x1000 + 3 * n)).collect();
        decoded.set_memo(ids[150]);
        assert!(decoded.memo(ids[150]) && !decoded.memo(ids[149]));
        decoded.next_round();
        assert!(!decoded.memo(ids[150]));
    }
    /// Review L2: a data query whose page is not the hint is answered from
    /// the intervals, not from another page's bits.
    #[test]
    fn a_data_query_off_the_hint_page_reads_the_intervals() {
        let data = [(0x2000u32, 0x2004u32)];
        let mut decoded = Decoded::default();
        decoded.id(0x1000);
        assert!(decoded.data_at(0x2002, &data, 1));
        assert!(!decoded.data_at(0x2008, &data, 1));
        assert!(!decoded.data_at(0x1002, &data, 1));
        decoded.id(0x2002);
        assert!(decoded.data_at(0x2002, &data, 1));
        assert!(!decoded.data_at(0x2004, &data, 1));
    }
}

/// Entries live in fixed-capacity chunks: past the first chunk, the arena
/// never reallocates or copies what it holds as it grows.
const CHUNK: usize = 1 << 16;
/// The first chunk's initial capacity (32 KiB of entries). It grows by
/// doubling to exactly CHUNK, so it copies at most 2 MiB once in a build.
const FIRST_CHUNK: usize = 1 << 10;

/// Page-local ids avoid a hash lookup on every instruction or visit. A page
/// covers 256 RVAs: 1 KiB of four-byte ids plus its relocation and published
/// data bits. The hint is an index, never a pointer into a growing Vec. All
/// pages and entries come from observed RVAs, never declared image/section
/// counts.
///
/// An entry is 16 bytes (asserted): its facts and, in their spare byte, the
/// immutable verdict bits (table root, R9, anchor, linked). Beside it, one
/// bit of the round memo per entry id. Per-walk visit state lives in
/// `Walked`, not here. The entry count is bounded by the distinct addresses decoded or
/// visited, which the shared decode allowance and the instruction-work
/// bound already bound.
#[cfg_attr(any(test, rdex_x86_validation), derive(Clone))]
pub(super) struct Decoded {
    index: AddressMap<usize>,
    pages: Vec<Page>,
    hint: usize,
    previous: usize,
    chunks: Vec<Vec<Facts>>,
    len: usize,
    /// The round memo: bit `id` is set iff entry `id` was charged in this
    /// round. A new round clears it: one bit per entry, so at most an eighth
    /// of a byte per entry is written per round.
    memo: Vec<u64>,
    /// Node linked to an entry by R4, for entries flagged `LINKED`: at most
    /// one per candidate.
    links: AddressMap<u32>,
    /// Linked node ids whose start entry was memoised in this round, each
    /// once (a memo bit is set once per round). At most the linked nodes.
    node_memo: Vec<u32>,
}
#[cfg_attr(any(test, rdex_x86_validation), derive(Clone))]
struct Page {
    page: u32,
    ids: Box<[u32; 256]>,
    /// HIGHLOW sites among the page's present code bytes, once `filled`.
    reloc: [u64; 4],
    /// Published data bytes for data generation `data_generation`.
    data: [u64; 4],
    /// Starts where some retained owner of the containment index has a
    /// strong instruction: the index's presence bits, kept here so a join
    /// over neighbouring bytes reads one page, not one entry per byte.
    strong: [u64; 4],
    filled: bool,
    data_generation: u32,
}
impl Default for Decoded {
    fn default() -> Self {
        Self {
            index: AddressMap::default(),
            pages: Vec::new(),
            hint: 0,
            previous: 0,
            chunks: Vec::new(),
            len: 0,
            memo: Vec::new(),
            links: AddressMap::default(),
            node_memo: Vec::new(),
        }
    }
}
/// A table root starts here (immutable after the roots are admitted).
pub(super) const TABLE_ROOT: u8 = 1;
/// R4 linked a node to this entry (see `Decoded::links`).
const LINKED: u8 = 2;
/// The R9 relocation verdict below is computed.
pub(super) const R9_KNOWN: u8 = 4;
/// A relocation site in `[at-3, next)` is neither the 4-byte immediate nor
/// the 4-byte displacement: immutable decode and relocation facts.
pub(super) const R9_BAD: u8 = 8;
/// The anchor verdict below is computed.
pub(super) const ANCHOR_KNOWN: u8 = 16;
/// `push imm32` whose immediate is a relocation site: the only instruction
/// the anchored-funclet reader can accept.
pub(super) const ANCHOR: u8 = 32;
fn bit(words: &[u64; 4], n: u32) -> bool {
    words[(n / 64) as usize] & (1 << (n % 64)) != 0
}
impl Decoded {
    fn entry(&self, id: usize) -> &Facts {
        &self.chunks[id / CHUNK][id % CHUNK]
    }
    fn entry_mut(&mut self, id: usize) -> &mut Facts {
        &mut self.chunks[id / CHUNK][id % CHUNK]
    }
    pub fn flags(&self, id: usize) -> u8 {
        self.entry(id).verdict
    }
    pub fn set_flags(&mut self, id: usize, bits: u8) {
        self.entry_mut(id).verdict |= bits;
    }
    /// Whether `at` lies in the published data intervals `data` of
    /// generation `generation`. The hint page's bits answer when it is the
    /// page of `at` (`id(at)` was the last lookup); any other page asks the
    /// intervals themselves.
    pub fn data_at(&mut self, at: u32, data: &[(u32, u32)], generation: u32) -> bool {
        let Some(page) = self.pages.get_mut(self.hint).filter(|p| p.page == at >> 8) else {
            return super::data(data, at);
        };
        if page.data_generation != generation {
            let lo = page.page << 8;
            let hi = lo.saturating_add(256);
            page.data = [0; 4];
            let mut i = data.partition_point(|r| r.1 <= lo);
            while let Some(&(a, b)) = data.get(i)
                && a < hi
            {
                for byte in a.max(lo)..b.min(hi) {
                    let n = byte - lo;
                    page.data[(n / 64) as usize] |= 1 << (n % 64);
                }
                i += 1;
            }
            page.data_generation = generation;
        }
        bit(&page.data, at & 255)
    }
    /// The relocation bits of `[lo, hi)` (at most 32 bytes) when the range lies
    /// in the hint page, else `None`. `bits` fills the page once.
    pub fn reloc_window(&mut self, lo: u32, hi: u32, bits: &Bits) -> Option<u32> {
        let page = &mut self.pages[self.hint];
        if lo >> 8 != page.page || (hi - 1) >> 8 != page.page {
            return None;
        }
        if !page.filled {
            let base = page.page << 8;
            for (word, n) in page.reloc.iter_mut().zip(0u32..) {
                *word = bits.window64(base + 64 * n);
            }
            page.filled = true;
        }
        let mut mask = 0;
        for at in lo..hi {
            if bit(&page.reloc, at & 255) {
                mask |= 1 << (at - lo);
            }
        }
        Some(mask)
    }
    /// Expire every round memo; facts and verdicts are kept.
    pub fn next_round(&mut self) {
        self.memo.fill(0);
        self.node_memo.clear();
    }
    pub fn memo(&self, id: usize) -> bool {
        self.memo
            .get(id / 64)
            .is_some_and(|word| word & (1 << (id % 64)) != 0)
    }
    pub fn set_memo(&mut self, id: usize) {
        if self.memo.len() <= id / 64 {
            // Grown to the entries already held, never past them.
            self.memo.resize(self.len.div_ceil(64), 0);
        }
        self.memo[id / 64] |= 1 << (id % 64);
        if self.flags(id) & LINKED != 0 {
            let node = self.links[&(id as u32)];
            self.node_memo.push(node);
        }
    }
    /// Link a node to its start entry; true when that entry is already
    /// memoised in this round (that earlier memo was not logged for it).
    pub fn link(&mut self, id: usize, node: usize) -> bool {
        let node = u32::try_from(node).expect("candidate-bounded node id");
        self.links.insert(id as u32, node);
        self.set_flags(id, LINKED);
        self.memo(id)
    }
    pub fn take_node_memo(&mut self) -> Vec<u32> {
        std::mem::take(&mut self.node_memo)
    }
    pub fn id(&mut self, at: u32) -> usize {
        self.slot(at)
    }
    /// Entries held: every id is below it.
    pub fn len(&self) -> usize {
        self.len
    }
    /// Point the hint at the page of `at` when it exists; never creates one.
    fn hint_page(&mut self, at: u32) -> Option<&mut Page> {
        let page = at >> 8;
        if self.pages.get(self.hint).is_none_or(|p| p.page != page) {
            let &found = self.index.get(&page)?;
            self.previous = self.hint;
            self.hint = found;
        }
        Some(&mut self.pages[self.hint])
    }
    /// The entry of `at` when one exists; never creates a page or entry.
    pub fn find(&mut self, at: u32) -> Option<usize> {
        let id = self.hint_page(at)?.ids[(at & 255) as usize];
        (id != 0).then(|| id as usize - 1)
    }
    /// The entry of `at`, marked as a strong start of the containment
    /// index; true when it was not marked before.
    pub fn mark_strong(&mut self, at: u32) -> (usize, bool) {
        let id = self.slot(at);
        let words = &mut self.pages[self.hint].strong;
        let n = at & 255;
        let fresh = !bit(words, n);
        words[(n / 64) as usize] |= 1 << (n % 64);
        (id, fresh)
    }
    /// The marked strong starts in `[lo, hi)`, at most 32 bytes: bit k is
    /// the start `lo + k`.
    pub fn strong_window(&mut self, lo: u32, hi: u32) -> u32 {
        let mut mask = 0;
        let mut at = lo;
        while at < hi {
            let page_end = (at | 255).saturating_add(1).min(hi).max(at + 1);
            if let Some(page) = self.hint_page(at) {
                let n = at & 255;
                let (word, shift) = ((n / 64) as usize, n % 64);
                let mut bits = page.strong[word] >> shift;
                if shift != 0 && word < 3 {
                    bits |= page.strong[word + 1] << (64 - shift);
                }
                let count = page_end - at;
                mask |= ((bits & ((1u64 << count) - 1)) as u32) << (at - lo);
            }
            at = page_end;
        }
        mask
    }
    /// Unmark every strong start: the containment index was dropped.
    pub fn clear_strong(&mut self) {
        for page in &mut self.pages {
            page.strong = [0; 4];
        }
    }
    /// Sizes for the opt-in profile line.
    pub fn stats(&self) -> String {
        format!("entries={} pages={}", self.len, self.pages.len())
    }
    fn slot(&mut self, at: u32) -> usize {
        let page = at >> 8;
        // A walk leaves its page for one auxiliary decode (a call target)
        // and comes back: the previous hint answers that return.
        if self.pages.get(self.hint).is_none_or(|p| p.page != page)
            && self
                .pages
                .get(self.previous)
                .is_some_and(|p| p.page == page)
        {
            std::mem::swap(&mut self.hint, &mut self.previous);
        }
        if self.pages.get(self.hint).is_none_or(|p| p.page != page) {
            self.previous = self.hint;
            self.hint = if let Some(&id) = self.index.get(&page) {
                id
            } else {
                let id = self.pages.len();
                self.pages.push(Page {
                    page,
                    ids: Box::new([0; 256]),
                    reloc: [0; 4],
                    data: [0; 4],
                    strong: [0; 4],
                    filled: false,
                    data_generation: 0,
                });
                self.index.insert(page, id);
                id
            };
        }
        let slot = (at & 255) as usize;
        let id = self.pages[self.hint].ids[slot];
        if id != 0 {
            return id as usize - 1;
        }
        let id = self.len;
        let mut unknown = Facts::invalid();
        unknown.len = u8::MAX;
        if id == 0 {
            // A small image never pays for a whole chunk: the first one
            // starts at FIRST_CHUNK entries and doubles up to CHUNK.
            self.chunks.push(Vec::with_capacity(FIRST_CHUNK));
        } else if id.is_multiple_of(CHUNK) {
            self.chunks.push(Vec::with_capacity(CHUNK));
        }
        self.chunks[id / CHUNK].push(unknown);
        self.len += 1;
        self.pages[self.hint].ids[slot] =
            u32::try_from(id + 1).expect("instruction/candidate bounded cache");
        id
    }
    /// The cached facts of entry `id`, once decoded.
    pub fn known(&self, id: usize) -> Option<Facts> {
        let facts = *self.entry(id);
        (facts.len != u8::MAX).then_some(facts)
    }
    /// Store the decode facts of entry `id`, keeping its verdict bits.
    pub fn store(&mut self, id: usize, facts: Facts) {
        let entry = self.entry_mut(id);
        *entry = Facts {
            verdict: entry.verdict,
            ..facts
        };
    }
}

/// One walk's visit state, keyed by decode entry id: the path masks seen and
/// the address's row in the walk's geometry. An open-addressed table whose
/// slots carry the walk's stamp, so a new walk starts empty without clearing
/// it. 16 bytes per slot; a walk visits at most MAX_FUNCTION_DECODE_BYTES
/// distinct addresses (each fresh visit decodes at least one byte), the
/// table stays at most half full, and a walk that grew it past
/// `WALKED_RETAINED` slots releases the excess when it finishes.
#[derive(Default)]
pub(super) struct Walked {
    slots: Vec<Visit>,
    stamp: u32,
    len: usize,
}
#[derive(Clone, Copy, Default)]
struct Visit {
    stamp: u32,
    id: u32,
    geometry: u32,
    mask: u16,
}
/// Slots kept between walks: 1 MiB.
const WALKED_RETAINED: usize = 1 << 16;
impl Walked {
    /// Start a walk: every slot of an earlier walk is stale.
    pub fn begin(&mut self) {
        // Most walks visit a hundred addresses or so: a table left large by
        // one long walk would spread every later probe over its whole size.
        if self.slots.len() > WALKED_RETAINED
            || (self.slots.len() > 256 && self.len * 8 < self.slots.len())
        {
            self.slots = Vec::new();
        }
        self.len = 0;
        self.stamp = self.stamp.wrapping_add(1);
        if self.stamp == 0 {
            self.slots.fill(Visit::default());
            self.stamp = 1;
        }
        if self.slots.is_empty() {
            self.slots.resize(64, Visit::default());
        }
    }
    fn find(&self, id: u32) -> usize {
        let mask = self.slots.len() - 1;
        // Fibonacci hashing: the product's top bits index the table.
        let bits = mask.count_ones();
        let mut at = (id.wrapping_mul(0x9e37_79b1) >> (32 - bits)) as usize & mask;
        loop {
            let slot = &self.slots[at];
            if slot.stamp != self.stamp || slot.id == id {
                return at;
            }
            at = (at + 1) & mask;
        }
    }
    fn grow(&mut self) {
        let old = std::mem::take(&mut self.slots);
        self.slots = vec![Visit::default(); old.len() * 2];
        for visit in old {
            if visit.stamp == self.stamp {
                let at = self.find(visit.id);
                self.slots[at] = visit;
            }
        }
    }
    /// Record a visit of entry `id` in this walk; `None` when an earlier
    /// visit dominates it, else whether it is the first and its slot.
    pub fn visit(&mut self, id: usize, dominates: u16, bit: u16) -> Option<(bool, usize)> {
        let id = id as u32;
        let mut at = self.find(id);
        if self.slots[at].stamp != self.stamp {
            if 2 * (self.len + 1) > self.slots.len() {
                self.grow();
                at = self.find(id);
            }
            self.len += 1;
            self.slots[at] = Visit {
                stamp: self.stamp,
                id,
                geometry: u32::MAX,
                mask: 0,
            };
        }
        let slot = &mut self.slots[at];
        if slot.mask & dominates != 0 {
            return None;
        }
        let fresh = slot.mask == 0;
        slot.mask |= bit;
        Some((fresh, at))
    }
    /// The geometry row of the visit in `slot`, `u32::MAX` before one.
    pub fn geometry(&self, slot: usize) -> u32 {
        self.slots[slot].geometry
    }
    pub fn set_geometry(&mut self, slot: usize, position: usize) {
        self.slots[slot].geometry =
            u32::try_from(position).expect("one-function instruction bound");
    }
}
