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
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub(super) struct Offsets {
    im: u8,
    ims: u8,
    dis: u8,
    diss: u8,
}
impl Offsets {
    pub fn immediate_offset(self) -> usize {
        self.im as usize
    }
    pub fn immediate_size(self) -> usize {
        self.ims as usize
    }
    pub fn displacement_offset(self) -> usize {
        self.dis as usize
    }
    pub fn displacement_size(self) -> usize {
        self.diss as usize
    }
}
/// The consumed decode facts. Addresses are kept as the image-relative values
/// every reader computes from them (`checked_sub(base)` then `u32`), with a
/// validity bit, rather than as 64-bit virtual addresses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Facts {
    near: u32,
    memory: u32,
    flags: u16,
    len: u8,
    flow: FlowControl,
    offsets: Offsets,
}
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
            offsets: Offsets {
                im: o.immediate_offset() as u8,
                ims: o.immediate_size() as u8,
                dis: o.displacement_offset() as u8,
                diss: o.displacement_size() as u8,
            },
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
        assert_eq!(std::mem::size_of::<Entry>(), 32);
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
        for at in 0..(CHUNK as u32 + 100) {
            let id = decoded.id(0x10_0000 + at);
            decoded.set_geometry(id, id);
        }
        assert_eq!(decoded.chunks[0].capacity(), CHUNK);
        for at in (0..(CHUNK as u32 + 100)).step_by(997) {
            let id = decoded.id(0x10_0000 + at);
            assert_eq!(decoded.geometry(id), id as u32);
        }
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
/// An entry is 32 bytes (asserted): facts, walk stamps, the round memo stamp
/// and immutable per-address verdict bits (table root, R9, anchor, linked).
/// Its count is bounded by the distinct addresses decoded or visited, which
/// the shared decode allowance and the instruction-work bound already bound.
#[cfg_attr(any(test, rdex_x86_validation), derive(Clone))]
pub(super) struct Decoded {
    index: AddressMap<usize>,
    pages: Vec<Page>,
    hint: usize,
    previous: usize,
    chunks: Vec<Vec<Entry>>,
    len: usize,
    /// The current decode-memo round. An entry is memoised in this round iff
    /// its stamp equals it: advancing the round expires every memo at once.
    /// It starts at 1 and advances once per round, so it never wraps.
    round: u16,
    /// Node linked to an entry by R4, for entries flagged `LINKED`: at most
    /// one per candidate.
    links: AddressMap<u32>,
    /// Linked node ids whose start entry was memoised in this round, each
    /// once (a stamp is set once per round). At most the linked nodes.
    node_memo: Vec<u32>,
}
// The u16 round stamp: one advance per promotion round after the first.
const _: () = assert!(MAX_X86_PROMOTION_ROUNDS < u16::MAX as usize);
#[cfg_attr(any(test, rdex_x86_validation), derive(Clone))]
struct Page {
    page: u32,
    ids: Box<[u32; 256]>,
    /// HIGHLOW sites among the page's present code bytes, once `filled`.
    reloc: [u64; 4],
    /// Published data bytes for data generation `data_generation`.
    data: [u64; 4],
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
            round: 1,
            links: AddressMap::default(),
            node_memo: Vec::new(),
        }
    }
}
#[derive(Clone, Copy)]
struct Entry {
    facts: Facts,
    generation: u32,
    geometry: u32,
    memo: u16,
    mask: u16,
    /// Immutable per-address bits, below.
    flags: u8,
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
    fn entry(&self, id: usize) -> &Entry {
        &self.chunks[id / CHUNK][id % CHUNK]
    }
    fn entry_mut(&mut self, id: usize) -> &mut Entry {
        &mut self.chunks[id / CHUNK][id % CHUNK]
    }
    pub fn flags(&self, id: usize) -> u8 {
        self.entry(id).flags
    }
    pub fn set_flags(&mut self, id: usize, bits: u8) {
        self.entry_mut(id).flags |= bits;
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
    /// Expire every round memo; facts and walk stamps are kept.
    pub fn next_round(&mut self) {
        self.round += 1;
        self.node_memo.clear();
    }
    pub fn memo(&self, id: usize) -> bool {
        self.entry(id).memo == self.round
    }
    pub fn set_memo(&mut self, id: usize) {
        let round = self.round;
        let entry = self.entry_mut(id);
        entry.memo = round;
        let linked = entry.flags & LINKED != 0;
        if linked {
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
        self.chunks[id / CHUNK].push(Entry {
            facts: unknown,
            generation: 0,
            geometry: u32::MAX,
            memo: 0,
            mask: 0,
            flags: 0,
        });
        self.len += 1;
        self.pages[self.hint].ids[slot] =
            u32::try_from(id + 1).expect("instruction/candidate bounded cache");
        id
    }
    /// The cached facts of entry `id`, once decoded.
    pub fn known(&self, id: usize) -> Option<Facts> {
        let facts = self.entry(id).facts;
        (facts.len != u8::MAX).then_some(facts)
    }
    pub fn store(&mut self, id: usize, facts: Facts) {
        self.entry_mut(id).facts = facts;
    }
    /// Record a visit of entry `id` in walk `generation`; `None` when an
    /// earlier visit of this walk dominates it, else whether it is the first.
    pub fn visit(&mut self, id: usize, generation: u32, dominates: u16, bit: u16) -> Option<bool> {
        let entry = self.entry_mut(id);
        if entry.generation != generation {
            entry.generation = generation;
            entry.mask = 0;
            entry.geometry = u32::MAX;
        }
        if entry.mask & dominates != 0 {
            return None;
        }
        let fresh = entry.mask == 0;
        entry.mask |= bit;
        Some(fresh)
    }
    pub fn geometry(&self, id: usize) -> u32 {
        self.entry(id).geometry
    }
    pub fn set_geometry(&mut self, id: usize, position: usize) {
        self.entry_mut(id).geometry =
            u32::try_from(position).expect("one-function instruction bound");
    }
}
