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
    #[inline]
    pub fn immediate_offset(self) -> usize {
        usize::from(self.0 & 15)
    }
    #[inline]
    pub fn immediate_size(self) -> usize {
        usize::from(self.0 >> 4 & 15)
    }
    #[inline]
    pub fn displacement_offset(self) -> usize {
        usize::from(self.0 >> 8 & 15)
    }
    #[inline]
    pub fn displacement_size(self) -> usize {
        usize::from(self.0 >> 12)
    }
}
/// The consumed decode facts. Addresses are kept as the image-relative values
/// every reader computes from them (`checked_sub(base)` then `u32`), with a
/// validity bit, rather than as 64-bit virtual addresses.
///
/// `verdict` and `memo` are not decode facts: they carry the decode cache's
/// immutable per-address verdict bits and its round memo stamp in the
/// entry's spare bytes, so one 16-byte entry answers a visit (C1c lever 5).
/// Equality compares the decode facts only.
#[derive(Clone, Copy, Debug)]
pub(super) struct Facts {
    near: u32,
    memory: u32,
    flags: u16,
    len: u8,
    flow: FlowControl,
    offsets: Offsets,
    verdict: u8,
    /// The round that last memoised the entry: 0 for none, else 1 to
    /// `MAX_X86_PROMOTION_ROUNDS` (64).
    memo: u8,
}
const _: () = assert!(std::mem::size_of::<Facts>() == 16);
const _: () = assert!(MAX_X86_PROMOTION_ROUNDS <= u8::MAX as usize);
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
/// What the fast decoder reads from an instruction: exactly the iced fields
/// `Facts::from_raw` consumes, for an instruction without prefixes.
#[derive(Clone, Copy, Debug)]
pub(super) struct Parts {
    pub len: u8,
    pub flow: FlowControl,
    pub mnemonic: Mnemonic,
    /// The near branch target as a 32-bit virtual address.
    pub near: Option<u64>,
    pub op0_memory: bool,
    pub op0_eax: bool,
    /// A memory operand's base and index registers are present.
    pub base: bool,
    pub index: bool,
    /// The SIB scale bits (0 without a SIB byte).
    pub scale: u8,
    /// The memory displacement as iced keeps it: sign-extended to 32 bits,
    /// then zero-extended; 0 without a memory operand.
    pub displacement: u64,
    /// (offset, size) of the displacement and of the immediate.
    pub displacement_at: (u8, u8),
    pub immediate: (u8, u8),
}
const NEAR: usize = 11;
const MEMORY: usize = 12;
const FS_ZERO: usize = 13;
/// X86-NOCF-D2 rule (l): the instruction is `lea`.
const LEA: usize = 14;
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
            memo: 0,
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
            i.mnemonic() == Mnemonic::Lea,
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
            memo: 0,
        }
    }
    /// The facts of an unprefixed instruction decoded by `fast`, computed
    /// field by field as `from_raw` computes them from iced's.
    pub fn from_parts(p: &Parts, base: u64) -> Self {
        let rva = |va: u64| va.checked_sub(base).and_then(|n| u32::try_from(n).ok());
        let near = p.near.and_then(rva);
        let memory = rva(p.displacement);
        let mut flags = 0;
        for (bit, value) in [
            p.near.is_some(),
            p.op0_memory,
            p.mnemonic == Mnemonic::Jmp,
            p.mnemonic == Mnemonic::Push,
            p.mnemonic == Mnemonic::Mov,
            p.mnemonic == Mnemonic::Hlt,
            false,
            p.op0_eax,
            !p.base,
            !p.index,
            p.scale == 2,
            near.is_some(),
            memory.is_some(),
            false,
            p.mnemonic == Mnemonic::Lea,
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
            len: p.len,
            flow: p.flow,
            offsets: Offsets::new(
                usize::from(p.immediate.0),
                usize::from(p.immediate.1),
                usize::from(p.displacement_at.0),
                usize::from(p.displacement_at.1),
            ),
            verdict: 0,
            memo: 0,
        }
    }
    // C1c: the accessors are `#[inline]`: they are read on every visit from
    // other modules, whose codegen units a change elsewhere can separate
    // from this one's (measured: the walk then runs 0.5 s slower on
    // chrome.dll x86).
    #[inline]
    fn flag(self, n: usize) -> bool {
        self.flags & (1 << n) != 0
    }
    #[inline]
    pub fn result(self) -> Option<(Self, Offsets)> {
        (self.len != 0).then_some((self, self.offsets))
    }
    #[inline]
    pub fn len(self) -> usize {
        self.len as usize
    }
    #[inline]
    pub fn flow_control(self) -> FlowControl {
        self.flow
    }
    /// A near branch's target RVA, when the target lies above the base and
    /// fits 32 bits.
    #[inline]
    pub fn near(self) -> Option<u32> {
        self.flag(NEAR).then_some(self.near)
    }
    /// The memory displacement as an RVA, under the same rule.
    #[inline]
    pub fn memory_rva(self) -> Option<u32> {
        self.flag(MEMORY).then_some(self.memory)
    }
    /// An `FS:[0]` operand: FS segment and a zero 64-bit displacement.
    #[inline]
    pub fn fs_zero(self) -> bool {
        self.flag(FS_ZERO)
    }
    #[inline]
    pub fn op0_kind(self) -> OpKind {
        if self.flag(0) {
            OpKind::NearBranch32
        } else if self.flag(1) {
            OpKind::Memory
        } else {
            OpKind::Register
        }
    }
    #[inline]
    pub fn mnemonic(self) -> Mnemonic {
        if self.flag(2) {
            Mnemonic::Jmp
        } else if self.flag(3) {
            Mnemonic::Push
        } else if self.flag(4) {
            Mnemonic::Mov
        } else if self.flag(5) {
            Mnemonic::Hlt
        } else if self.flag(LEA) {
            Mnemonic::Lea
        } else {
            Mnemonic::INVALID
        }
    }
    #[inline]
    pub fn op0_register(self) -> Register {
        if self.flag(7) {
            Register::EAX
        } else {
            Register::None
        }
    }
    #[inline]
    pub fn memory_base(self) -> Register {
        if self.flag(8) {
            Register::None
        } else {
            Register::EAX
        }
    }
    #[inline]
    pub fn memory_index(self) -> Register {
        if self.flag(9) {
            Register::None
        } else {
            Register::EAX
        }
    }
    #[inline]
    pub fn memory_index_scale(self) -> u32 {
        if self.flag(10) { 4 } else { 1 }
    }
}
#[cfg(test)]
#[cfg(rdex_x86_lab)]
mod tests {
    use super::*;
    /// C1b part 2: the cache's charge is its buffers, read from their own
    /// capacities, with a block slack each and, per page, its place map as a
    /// heap block (C1c lever 2) and an index item; while a buffer grows, its
    /// old block is charged too, and nothing else.
    #[test]
    fn the_decode_charge_is_its_buffers_and_its_copies() {
        use std::mem::size_of;
        let mut decoded = Decoded::default();
        let mut growths = 0;
        let mut unasked = 0;
        // Two interleaved runs, so pages fill unevenly and blocks of
        // different pages alternate.
        for n in 0..200_000u32 {
            let at = if n % 2 == 0 {
                n * 3
            } else {
                0x100_0000 + n * 5
            };
            let pages = decoded.pages.capacity();
            let first = decoded.chunks.first().map_or(0, Vec::capacity);
            let before = decoded.held_bytes();
            let mut asked = None;
            decoded.try_id(at, |_, bytes| {
                asked = Some(bytes);
                true
            });
            // C1c part 1: an entry that fits the room held asks no bytes,
            // and the cache then holds exactly what it held.
            let Some((during, after)) = asked.expect("a new entry is asked for") else {
                assert_eq!(decoded.held_bytes(), before, "entry {n}");
                assert_eq!(decoded.pages.capacity(), pages, "entry {n}");
                unasked += 1;
                continue;
            };
            let held: usize = decoded.chunks.iter().map(Vec::capacity).sum();
            let buffers = decoded.chunks.len() + 1;
            let expected = (held * size_of::<Entry>()
                + decoded.pages.capacity() * size_of::<Page>()) as u64
                + buffers as u64 * LARGE_BLOCK_SLACK
                + decoded.pages.len() as u64 * (heap_block(256) + INDEX_SLOT_BYTES);
            assert_eq!(after, expected, "entry {n}");
            assert_eq!(after, decoded.held_bytes(), "entry {n}");
            let mut copied = 0;
            if decoded.pages.capacity() != pages {
                copied += pages * size_of::<Page>();
            }
            if decoded.chunks.len() == 1 && decoded.chunks[0].capacity() != first {
                copied += first * size_of::<Entry>();
            }
            growths += usize::from(copied != 0);
            assert_eq!(during - after, copied as u64, "entry {n}");
        }
        assert!(growths > 10);
        assert!(unasked > 100_000);
        assert!(decoded.chunks.len() > 2);
        // Every id is below the ids made, a whole number of blocks, and at
        // most `BLOCK - 1` per page go unused.
        assert!(decoded.len().is_multiple_of(BLOCK));
        assert!(decoded.len() - decoded.entries < decoded.pages.len() * BLOCK);
        // The page index item is at least a `(u32, usize)` slot and its
        // control byte, three times over 7/8.
        const {
            assert!(INDEX_SLOT_BYTES * 7 >= 3 * 8 * (size_of::<(u32, usize)>() as u64 + 1));
        }
    }
    /// S3-V lever 4, review follow-up: the page index's `u32` places
    /// round-trip for pages at both ends of the RVA space, the top page
    /// (2^24 - 1) included. A place itself near 2^24 is not built: it needs
    /// 2^24 pages of more than 256 bytes each, over 4 GiB.
    #[test]
    fn page_places_round_trip_at_the_ends_of_the_rva_space() {
        let mut decoded = Decoded::default();
        let ats = [
            0u32,
            0xff,
            0x100,
            0x7fff_ffff,
            0x8000_0000,
            u32::MAX - 256,
            u32::MAX - 1,
            u32::MAX,
        ];
        let made: Vec<_> = ats.iter().map(|&at| (at, decoded.id(at))).collect();
        for &(at, id) in &made {
            assert_eq!(decoded.find(at), Some(id), "{at:#x}");
            let place = decoded.index[&(at >> 8)];
            assert_eq!(decoded.pages[place as usize].page, at >> 8, "{at:#x}");
        }
        assert_eq!(
            decoded.pages[decoded.index[&0xff_ffff] as usize].page,
            0xff_ffff
        );
        assert_eq!(decoded.index.len(), 6, "one place per distinct page");
    }
    /// C1c lever 2: a page's place map answers every slot in any insertion
    /// order, the 256th entry included; its entries take blocks of `BLOCK`
    /// ids, interleaved with another page's, and keep their ids.
    #[test]
    fn page_places_answer_every_slot_in_any_order() {
        let mut decoded = Decoded::default();
        let mut made = Vec::new();
        // Every slot of one page, in a scattered order, interleaved with a
        // neighbour's.
        for k in 0..256u32 {
            let slot = (k * 167) % 256;
            assert_eq!(decoded.find(0x4000 + slot), None);
            made.push((0x4000 + slot, decoded.id(0x4000 + slot)));
            if k % 20 == 0 {
                made.push((0x4100 + k, decoded.id(0x4100 + k)));
            }
            let page = &decoded.pages[decoded.index[&0x40] as usize];
            assert_eq!(usize::from(page.count), k as usize + 1);
            assert_eq!(page.full, k == 255);
        }
        let mut ids: Vec<_> = made.iter().map(|&(_, id)| id).collect();
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), made.len(), "every entry its own id");
        for &(at, id) in &made {
            assert_eq!(decoded.find(at), Some(id), "{at:#x}");
            assert_eq!(decoded.id(at), id, "{at:#x}");
            assert!(id < decoded.len());
        }
        assert_eq!(decoded.find(0x4101), None);
        assert_eq!(decoded.entries, 256 + 13);
        assert_eq!(decoded.len(), (16 + 1) * BLOCK);
    }
    #[test]
    fn compact_size_and_consumed_fields() {
        assert_eq!(std::mem::size_of::<Facts>(), 16);
        assert_eq!(std::mem::size_of::<Entry>(), 16);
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
    /// X86-NOCF-PERF: the inline hint answer is `try_id`'s whenever it
    /// answers, over lookups that move between pages, return to the
    /// previous page and make entries; `try_id` then asks no admission.
    #[test]
    fn the_hinted_entry_is_the_try_id_entry() {
        let mut decoded = Decoded::default();
        let mut answered = 0;
        // Three passes over one sequence: the first makes the entries, the
        // later ones find them, through the hint or the slow path.
        for n in 0..60_000u32 {
            let m = n % 20_000;
            let at = match m % 5 {
                0 => m * 7,
                1 => m * 7 + 1,
                2 => 0x40_0000 + (m % 1000) * 3,
                3 => m * 7 - (m % 3),
                _ => 0x40_0000 + (m % 997) * 3,
            };
            if let Some(id) = decoded.hinted_id(at) {
                answered += 1;
                let made = decoded.try_id(at, |_, _| panic!("an existing entry asks nothing"));
                assert_eq!(made, Some(id), "{at:#x}");
            } else {
                assert!(decoded.try_id(at, |_, _| true).is_some());
            }
        }
        assert!(answered > 5_000, "{answered}");
    }
    /// L2r: strong-start marks answer a window across a page edge, report
    /// a mark's first setting once, and clear together.
    #[test]
    fn strong_marks_answer_windows_across_pages() {
        let mut decoded = Decoded::default();
        // C1b part 3: marking makes no entry.
        assert!(decoded.mark_strong(0x10fe).is_none());
        assert_eq!(decoded.len(), 0);
        for at in [0x10fe, 0x1100, 0x1102, 0x113f, 0x1140] {
            decoded.id(at);
            assert!(decoded.mark_strong(at).expect("an entry").1);
        }
        assert!(!decoded.mark_strong(0x1100).expect("an entry").1);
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
    /// L3s: verdict bits share the entry with the facts and survive a
    /// store of the facts; equality ignores them.
    #[test]
    fn verdict_bits_survive_a_facts_store() {
        let mut decoded = Decoded::default();
        let id = decoded.id(0x1000);
        decoded.set_flags(id, TABLE_ROOT | R9_KNOWN);
        let mut facts = Facts::invalid();
        facts.len = 3;
        decoded.store(id, facts);
        assert_eq!(decoded.flags(id), TABLE_ROOT | R9_KNOWN);
        assert_eq!(decoded.known(id), Some(facts));
        decoded.set_memo(id);
        assert!(decoded.memo(id));
        decoded.next_round();
        assert!(!decoded.memo(id) && decoded.flags(id) == TABLE_ROOT | R9_KNOWN);
    }
    /// Whether a visit was made, and if so whether it was the first.
    fn made(visit: Visit) -> Option<bool> {
        match visit {
            Visit::Made(fresh, _) => Some(fresh),
            _ => None,
        }
    }
    /// C1c lever 5: the walk state is the current walk's, per RVA, in the
    /// pool's quarter blocks; a new walk meets none of an old walk's state,
    /// the memo stamp and the facts are the entry's own, and the pool grows
    /// only when admitted, counted with the cache.
    #[test]
    fn the_walk_state_is_the_walks_own() {
        let free = |_, _| true;
        let mut decoded = Decoded::default();
        let a = decoded.id(0x1000);
        decoded.round = MAX_X86_PROMOTION_ROUNDS as u16;
        decoded.set_memo(a);
        decoded.begin_walk();
        decoded.id(0x1000);
        let Visit::Made(true, state) = decoded.visit(0x1000, 0, 1 << 15, free) else {
            panic!("a first visit");
        };
        assert_eq!(decoded.geometry(0x1000), u32::MAX);
        assert_eq!(decoded.geometry_of(state), u32::MAX);
        let row = (1 << 20) - 1;
        decoded.set_geometry_of(state, row);
        assert_eq!(decoded.geometry(0x1000), row as u32);
        assert_eq!(decoded.visit(0x1000, 1 << 15, 1, free), Visit::Dominated);
        assert_eq!(
            decoded.visit(0x1000, 1, 1, free),
            Visit::Made(false, state),
            "a later visit finds the same state"
        );
        assert_eq!(decoded.geometry(0x1000), row as u32);
        // The neighbours in the quarter and in the next one start empty.
        for at in [0x1001, 0x1040, 0x10ff] {
            decoded.id(at);
            assert_eq!(decoded.geometry(at), u32::MAX);
            assert_eq!(made(decoded.visit(at, 1 << 15, 1 << 15, free)), Some(true));
        }
        assert_eq!(decoded.taken, 3);
        assert!(decoded.memo(a) && decoded.known(a).is_none());
        // C1d part 4: a visit whose page is not the hint finds its page.
        decoded.id(0x1000);
        decoded.id(0x2000);
        assert_eq!(decoded.visit(0x1000, 1 << 15, 1, free), Visit::Dominated);
        assert_eq!(decoded.geometry(0x1000), row as u32);
        // C1d2: an RVA with no page is a broken invariant, not a refusal,
        // and makes no state.
        assert!(decoded.find(0x50_0000).is_none());
        assert_eq!(decoded.visit(0x50_0000, 0, 1, free), Visit::Missing);
        assert!(decoded.find(0x50_0000).is_none());
        assert_eq!(decoded.taken, 3);
        // A new walk meets none of it, and reuses the blocks.
        decoded.begin_walk();
        decoded.id(0x1000);
        assert_eq!(decoded.geometry(0x1000), u32::MAX);
        assert_eq!(
            made(decoded.visit(0x1000, 1 << 15, 1 << 15, free)),
            Some(true)
        );
        assert_eq!(decoded.taken, 1);
        // Past u32::MAX walks the stamps restart without meeting old ones.
        decoded.walk = u32::MAX;
        decoded.begin_walk();
        assert_eq!(decoded.walk, 1);
        decoded.id(0x1000);
        assert_eq!(
            made(decoded.visit(0x1000, 1 << 15, 1 << 15, free)),
            Some(true)
        );
        // Growth is asked for, refused leaves the pool as it was.
        decoded.begin_walk();
        let blocks = decoded.pool_capacity();
        let mut refused = 0;
        for page in 0..(blocks as u32 + 8) {
            let at = 0x10_0000 + page * 256;
            decoded.id(at);
            let before = decoded.held_bytes();
            let mut asked = None;
            let visit = decoded.visit(at, 1, 1, |during, after| {
                asked = Some((during, after));
                false
            });
            if let Some((during, after)) = asked {
                assert_eq!(visit, Visit::Refused);
                assert_eq!(decoded.held_bytes(), before);
                assert!(during > after && after > before);
                refused += 1;
                break;
            }
            assert_eq!(made(visit), Some(true));
        }
        assert_eq!(refused, 1);
        decoded.next_round();
        assert!(!decoded.memo(a));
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
/// covers 256 RVAs. Its entries live in blocks of `BLOCK` consecutive ids,
/// taken as it fills, in the order they are made, so an entry's id is its
/// block's and its place in it: the page holds a byte per RVA naming the
/// place of its entry (`map`) and the ids of its blocks (C1c lever 2), plus
/// its relocation and published data bits. The hint is an index, never a
/// pointer into a growing Vec. All pages and entries come from observed
/// RVAs, never declared image/section counts.
///
/// The ids, and the entries' storage, are blocks: at most `BLOCK - 1`
/// unused entries per page. On chrome.dll x86 a page holds 82 entries on
/// average (`x86-c1c-diag`: 464,550 of 513,030 pages hold 65 to 128, 22
/// more than 192): this replaced a 1 KiB box of 256 ids per page. Two
/// alternatives were measured and refused: the page's ids in RVA order
/// found by rank (2.2 s slower on chrome.dll, for an insertion moves the
/// list's tail), and a byte map with an id list (1.0 s slower, for a
/// lookup reads two cold lines). A per-page base with 16-bit offsets does
/// not fit: 423,598 of those pages span more than 2^20 ids, for their
/// entries are made over many walks.
///
/// An entry is 16 bytes (asserted): its facts with, in their spare bytes,
/// the immutable verdict bits (table root, R9, anchor, linked) and the round
/// memo stamp. The walk state (path mask and geometry row) is the current
/// walk's, in a pool of quarter-page blocks found through the page record
/// the lookup already holds (C1c lever 5; lever 1 had packed it into the
/// entry, at 24 bytes). An earlier move to a per-walk table keyed by a hash
/// cost a probe per visit and measured slower; this one keys by page. The
/// entry count is bounded by the distinct addresses decoded or visited,
/// which the shared decode allowance and the instruction-work bound already
/// bound, and at most `BLOCK - 1` unused per page.
#[cfg_attr(all(rdex_x86_lab, any(test, rdex_x86_validation)), derive(Clone))]
pub(super) struct Decoded {
    /// A page's place in `pages`, by page. S3-V lever 4: a `u32`, for a
    /// page is an RVA over 256, so its place is below 2^24; an item is
    /// half a `(u32, usize)` one, which `INDEX_SLOT_BYTES` still charges.
    index: AddressMap<u32>,
    pages: Vec<Page>,
    hint: usize,
    previous: usize,
    chunks: Vec<Vec<Entry>>,
    /// Entry ids made, a whole number of blocks: every id is below it.
    len: usize,
    /// Entries made: ids given to an RVA.
    entries: usize,
    /// The chunks' capacities, summed: entries the cache has room for.
    entry_capacity: usize,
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
    /// The current walk's stamp (C1c lever 5): a page whose `walk` differs
    /// has no walk state in it yet.
    walk: u32,
    /// The walk state, a block per page quarter the current walk visited,
    /// reused by the next walks: as many blocks as the most quarters one
    /// walk visited, each a quarter that holds one of its fresh
    /// instructions, so at most one per fresh instruction (fewer than
    /// MAX_FUNCTION_DECODE_BYTES), and grown within the ceiling.
    pool: Vec<Quarter>,
    /// Blocks of `pool` the current walk has taken.
    taken: usize,
}
/// An entry is its facts, with the verdict bits and the memo stamp in their
/// spare bytes: 16 bytes (C1c lever 5). The walk state is the walk's own,
/// in `Decoded::pool`, keyed by page, never by a hash.
#[derive(Clone, Copy)]
struct Entry {
    facts: Facts,
}
const _: () = assert!(std::mem::size_of::<Entry>() == 16);
/// Walk state slots per pool block: a quarter of a page (C1c lever 5).
const QUARTER: usize = 64;
/// A page quarter the current walk has no block for.
const NO_BLOCK: u32 = u32::MAX;
/// A pool block: per RVA of a page quarter, the path mask of its visits in
/// the current walk (bits 0-15) and one more than its geometry row (bits
/// 16-47; 0 for none). A row is the index of one fresh instruction of one
/// walk, fewer than 2^20 (the fresh-byte guard), so it fits.
type Quarter = [u64; QUARTER];
const _: () = assert!(MAX_FUNCTION_DECODE_BYTES as u64 + 1 < 1 << 32);
/// What a pool of `capacity` blocks holds: the blocks and a block slack.
fn pool_bytes(capacity: usize) -> u64 {
    if capacity == 0 {
        0
    } else {
        (capacity * std::mem::size_of::<Quarter>()) as u64 + LARGE_BLOCK_SLACK
    }
}
/// What a visit found (C1c lever 5).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Visit {
    /// Its first visit in this walk, or not, and where the walk state it
    /// recorded is (C1d: its geometry row is read and set there).
    Made(bool, WalkState),
    /// An earlier visit of this walk dominates it.
    Dominated,
    /// The walk-state pool could not grow within the ceiling.
    Refused,
    /// `at` has no page (C1d2): every caller makes its entry first, so this
    /// is a broken invariant, never a ceiling's cut. The walk names it as
    /// one (`Invariant::WalkStatePage`).
    Missing,
}
/// One RVA's walk state in the current walk (C1d part 4): its block of the
/// pool and its place there. Blocks are indexes, so it stays valid while
/// the pool grows; it is the current walk's until the next `begin_walk`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) struct WalkState {
    block: u32,
    place: u32,
}
/// Entries per block of a page (C1c lever 2): the ids a page takes at once.
const BLOCK: usize = 16;
/// A page's blocks: enough for an entry at every one of its 256 RVAs.
const BLOCKS: usize = 256 / BLOCK;
// A block never straddles an entry chunk.
const _: () = assert!(FIRST_CHUNK.is_multiple_of(BLOCK) && CHUNK.is_multiple_of(BLOCK));
/// A page's place map, as a heap block.
const MAP_BYTES: u64 = heap_block(256);
/// The hot fields first: the page, the walk state's keys, its place map and
/// its blocks, which every lookup and visit reads.
#[cfg_attr(all(rdex_x86_lab, any(test, rdex_x86_validation)), derive(Clone))]
#[repr(C)]
struct Page {
    page: u32,
    /// The walk that last visited the page (C1c lever 5): `quarters` are
    /// that walk's.
    walk: u32,
    /// Per RVA of the page, 0 for none, else one more than the place of
    /// its entry: its block is `blocks[place / BLOCK]`, its id that block's
    /// first id plus `place % BLOCK`.
    map: Box<[u8; 256]>,
    /// Entries made: the next entry's place.
    count: u16,
    /// Every RVA has an entry: a zero byte of `map` is then the place 255,
    /// the one place a byte cannot name beside "none".
    full: bool,
    filled: bool,
    data_generation: u32,
    /// Per quarter of the page, its walk-state block in the pool, or
    /// `NO_BLOCK`, for the walk `walk`.
    quarters: [u32; 4],
    /// The first id of each block taken, in order.
    blocks: [u32; BLOCKS],
    /// HIGHLOW sites among the page's present code bytes, once `filled`.
    reloc: [u64; 4],
    /// Published data bytes for data generation `data_generation`.
    data: [u64; 4],
    /// Starts where some retained owner of the containment index has a
    /// strong instruction: the index's presence bits, kept here so a join
    /// over neighbouring bytes reads one page, not one entry per byte.
    strong: [u64; 4],
}
const _: () = assert!(std::mem::size_of::<Page>() == 200);
impl Page {
    fn new(page: u32) -> Self {
        Self {
            page,
            walk: 0,
            count: 0,
            full: false,
            filled: false,
            quarters: [NO_BLOCK; 4],
            map: Box::new([0; 256]),
            blocks: [0; BLOCKS],
            reloc: [0; 4],
            data: [0; 4],
            strong: [0; 4],
            data_generation: 0,
        }
    }
    /// The entry of `slot`, when it has one.
    #[inline]
    fn id(&self, slot: u32) -> Option<usize> {
        let byte = self.map[slot as usize];
        let place = if byte != 0 {
            usize::from(byte) - 1
        } else if self.full {
            255
        } else {
            return None;
        };
        Some(self.blocks[place / BLOCK] as usize + place % BLOCK)
    }
    /// Whether the next entry needs a new block.
    fn needs_block(&self) -> bool {
        usize::from(self.count).is_multiple_of(BLOCK)
    }
    /// Give `slot`, which has no entry, the next place: in a new block whose
    /// first id is `block` when `needs_block`. Its id.
    fn insert(&mut self, slot: u32, block: u32) -> usize {
        let place = usize::from(self.count);
        if place.is_multiple_of(BLOCK) {
            self.blocks[place / BLOCK] = block;
        }
        self.count += 1;
        if place < 255 {
            self.map[slot as usize] = place as u8 + 1;
        } else {
            self.full = true;
        }
        self.blocks[place / BLOCK] as usize + place % BLOCK
    }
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
            entries: 0,
            entry_capacity: 0,
            round: 1,
            links: AddressMap::default(),
            node_memo: Vec::new(),
            walk: 0,
            pool: Vec::new(),
            taken: 0,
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
/// Its scope anchor row is recorded (C1c part 3): once per instruction.
pub(super) const ANCHOR_RECORDED: u8 = 64;
// The verdict bits share one byte: each is its own bit (a shared bit reads
// one verdict as another, and the anchor's only reader is a diagnostic,
// which no decision would expose).
const _: () = assert!(
    (TABLE_ROOT | LINKED | R9_KNOWN | R9_BAD | ANCHOR_KNOWN | ANCHOR | ANCHOR_RECORDED)
        .count_ones()
        == 7
);
fn bit(words: &[u64; 4], n: u32) -> bool {
    words[(n / 64) as usize] & (1 << (n % 64)) != 0
}
impl Decoded {
    #[inline]
    fn entry(&self, id: usize) -> &Entry {
        &self.chunks[id / CHUNK][id % CHUNK]
    }
    #[inline]
    fn entry_mut(&mut self, id: usize) -> &mut Entry {
        &mut self.chunks[id / CHUNK][id % CHUNK]
    }
    #[inline]
    pub fn flags(&self, id: usize) -> u8 {
        self.entry(id).facts.verdict
    }
    #[inline]
    pub fn set_flags(&mut self, id: usize, bits: u8) {
        self.entry_mut(id).facts.verdict |= bits;
    }
    /// Whether `at` lies in the published data intervals `data` of
    /// generation `generation`. The hint page's bits answer when it is the
    /// page of `at` (`id(at)` was the last lookup); any other page asks the
    /// intervals themselves.
    #[inline]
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
    /// The relocation bits of `[lo, hi)` when the range lies in the hint page,
    /// else `None`. `bits` fills the page once.
    ///
    /// Precondition: `0 < hi` and `lo <= hi <= lo + 32`, so the window fits
    /// the returned `u32`. It is checked only by a `debug_assert!`; release
    /// builds truncate a longer window. The one caller, `r9_bad`, asks for
    /// one instruction, at most 18 bytes.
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
        // S3-V lever 2: the window's bits in one word read; `hi - lo` is at
        // most 32, so they fit the mask.
        debug_assert!(hi - lo <= 32, "a relocation window of {} bytes", hi - lo);
        Some(super::bit_span(&page.reloc, (lo & 255) as usize, (hi - lo) as usize) as u32)
    }
    /// Expire every round memo; facts, verdicts and walk stamps are kept.
    pub fn next_round(&mut self) {
        self.round += 1;
        self.node_memo.clear();
    }
    #[inline]
    pub fn memo(&self, id: usize) -> bool {
        u16::from(self.entry(id).facts.memo) == self.round
    }
    #[inline]
    pub fn set_memo(&mut self, id: usize) {
        // The round is at most MAX_X86_PROMOTION_ROUNDS (asserted at `Facts`).
        let round = self.round as u8;
        let entry = self.entry_mut(id);
        entry.facts.memo = round;
        if entry.facts.verdict & LINKED != 0 {
            // Unreachable panic: `link` inserts the link before it sets
            // `LINKED`, and no link is ever removed.
            let node = self.links[&(id as u32)];
            self.node_memo.push(node);
        }
    }
    /// Link a node to its start entry; true when that entry is already
    /// memoised in this round (that earlier memo was not logged for it).
    pub fn link(&mut self, id: usize, node: usize) -> bool {
        // Unreachable: node ids are dense indexes of distinct u32 RVAs.
        let node = u32::try_from(node).expect("candidate-bounded node id");
        self.links.insert(id as u32, node);
        self.set_flags(id, LINKED);
        self.memo(id)
    }
    pub fn take_node_memo(&mut self) -> Vec<u32> {
        std::mem::take(&mut self.node_memo)
    }
    /// The entry of `at`, made outside the allowance and the ceiling: the
    /// shadow's and the tests' own lookups only.
    #[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
    pub fn id(&mut self, at: u32) -> usize {
        self.slot(at)
    }
    /// Entry ids made, in whole blocks: every id is below it.
    pub fn len(&self) -> usize {
        self.len
    }
    /// Entries made: RVAs with an entry.
    pub fn entries(&self) -> usize {
        self.entries
    }
    /// Point the hint at the page of `at` when it exists; never creates one.
    #[inline]
    fn hint_page(&mut self, at: u32) -> Option<&mut Page> {
        let page = at >> 8;
        if self.pages.get(self.hint).is_none_or(|p| p.page != page) {
            let found = *self.index.get(&page)? as usize;
            self.previous = self.hint;
            self.hint = found;
        }
        Some(&mut self.pages[self.hint])
    }
    /// The entry of `at` when one exists; never creates a page or entry.
    #[inline]
    pub fn find(&mut self, at: u32) -> Option<usize> {
        self.hint_page(at)?.id(at & 255)
    }
    /// The entry of `at`, marked as a strong start of the containment
    /// index; true when it was not marked before. `None` when `at` has no
    /// entry: no entry is made here, outside the allowance and the ceiling
    /// (C1b part 3). Every strong start was walked, so it has one; the
    /// caller checks it as an invariant (`Invariant::StrongStartEntry`).
    pub fn mark_strong(&mut self, at: u32) -> Option<(usize, bool)> {
        let id = self.find(at)?;
        let words = &mut self.pages[self.hint].strong;
        let n = at & 255;
        let fresh = !bit(words, n);
        words[(n / 64) as usize] |= 1 << (n % 64);
        Some((id, fresh))
    }
    /// The marked strong starts in `[lo, hi)`, at most 32 bytes: bit k is
    /// the start `lo + k`.
    pub fn strong_window(&mut self, lo: u32, hi: u32) -> u32 {
        debug_assert!(hi - lo <= 32, "a strong window of {} bytes", hi - lo);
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
    /// Pages held: at most one per 256 RVAs holding an entry.
    pub fn pages(&self) -> usize {
        self.pages.len()
    }
    /// The bytes the cache holds, from its own capacities: the entry
    /// chunks, the page records and their place maps, and the page index (a
    /// key and a value per slot). The tests' memory figure.
    #[cfg(test)]
    #[cfg(rdex_x86_lab)]
    pub fn retained_bytes(&self) -> u64 {
        use std::mem::size_of;
        let entries = self.chunks.iter().map(Vec::capacity).sum::<usize>() * size_of::<Entry>();
        let pages =
            self.pages.capacity() * size_of::<Page>() + self.pages.len() * size_of::<[u8; 256]>();
        let index = self.index.capacity() * size_of::<(u32, u32)>();
        (entries + pages + index) as u64
    }
    /// R4's links, for the per-node bytes test (C1b part 2).
    #[cfg(test)]
    #[cfg(rdex_x86_lab)]
    pub fn links_map(&self) -> &AddressMap<u32> {
        &self.links
    }
    /// Sizes for the opt-in profile line.
    pub fn stats(&self) -> String {
        format!(
            "entries={} ids={} pages={}",
            self.entries,
            self.len,
            self.pages.len()
        )
    }
    /// The bytes the cache holds (C1 part 2's `Held::Decode`), read from
    /// the buffers themselves, independently of the running count it keeps
    /// (C1b part 3): the entry chunks and the page records by capacity, each
    /// buffer's block slack, and per page its place map as a heap block
    /// (C1c lever 2) and its index slot.
    #[cfg(test)]
    #[cfg(rdex_x86_lab)]
    pub fn held_bytes(&self) -> u64 {
        use std::mem::size_of;
        let entries: usize = self.chunks.iter().map(Vec::capacity).sum();
        let buffers = self.chunks.len() + usize::from(self.pages.capacity() != 0);
        let maps: u64 = self
            .pages
            .iter()
            .map(|p| heap_block(size_of_val(&*p.map)))
            .sum();
        let pool = if self.pool.capacity() == 0 {
            0
        } else {
            (self.pool.capacity() * size_of::<Quarter>()) as u64 + LARGE_BLOCK_SLACK
        };
        (entries * size_of::<Entry>() + self.pages.capacity() * size_of::<Page>()) as u64
            + buffers as u64 * LARGE_BLOCK_SLACK
            + self.pages.len() as u64 * INDEX_SLOT_BYTES
            + maps
            + pool
    }
    /// What `held_with` counts at these capacities: the entry chunks and
    /// page records by capacity, a block slack per buffer
    /// (`LARGE_BLOCK_SLACK`), per page its place map as a heap block (C1c
    /// lever 2) and its index item (C1b part 2), and the walk-state pool by
    /// capacity (C1c lever 5).
    fn held_with(&self, entries: usize, page_capacity: usize, pages: usize) -> u64 {
        use std::mem::size_of;
        let buffers = entries.div_ceil(CHUNK) + usize::from(page_capacity != 0);
        (entries * size_of::<Entry>() + page_capacity * size_of::<Page>()) as u64
            + buffers as u64 * LARGE_BLOCK_SLACK
            + pages as u64 * (MAP_BYTES + INDEX_SLOT_BYTES)
            + pool_bytes(self.pool.capacity())
    }
    /// What the cache holds now (`Held::Decode`).
    fn held_now(&self) -> u64 {
        self.held_with(self.entry_capacity, self.pages.capacity(), self.pages.len())
    }
    /// The old blocks a growth copies from, held beside the new ones while
    /// it runs (C1b part 2): the page records' when they grow to
    /// `page_capacity`, and the first entry chunk's when it doubles.
    fn copied(&self, growth: usize, page_capacity: usize) -> u64 {
        use std::mem::size_of;
        let pages = if page_capacity != self.pages.capacity() {
            self.pages.capacity() * size_of::<Page>()
        } else {
            0
        };
        let first = match self.chunks.first() {
            Some(first) if growth != 0 && self.len < CHUNK => first.capacity() * size_of::<Entry>(),
            _ => 0,
        };
        (pages + first) as u64
    }
    /// The entry capacity one more block adds: the first chunk starts at
    /// FIRST_CHUNK and doubles to CHUNK; past it, a new chunk every CHUNK.
    /// Blocks fill chunks exactly, so a block never straddles two.
    fn entry_growth(&self) -> usize {
        let id = self.len;
        match self.chunks.first() {
            None => FIRST_CHUNK,
            Some(first) if id < CHUNK => {
                if first.len() == first.capacity() {
                    first.capacity()
                } else {
                    0
                }
            }
            Some(_) if id.is_multiple_of(CHUNK) => CHUNK,
            Some(_) => 0,
        }
    }
    /// An entry made outside the allowance and the ceiling: the shadow's
    /// and the tests' only (C1b part 3).
    #[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
    fn slot(&mut self, at: u32) -> usize {
        // Unreachable: an admission that always answers true makes every
        // entry it is asked for.
        self.slot_within(at, |_, _| true)
            .expect("an unbounded slot is always made")
    }
    /// The entry of `at`, made only when `admit` allows it (review M1, C1
    /// finding 2: the decode-cache allowance; C1 part 2: the retained-bytes
    /// ceiling). `admit` is asked once, only when a new entry is needed,
    /// with whether a new page comes with it and, when the cache must grow
    /// for it (a new page, a new chunk or a doubling of the first), the
    /// bytes it holds while it grows (C1b part 2: the old blocks it copies
    /// from too) and the bytes it then holds; only then does it grow. An
    /// entry that fits the room already held asks with `None` (C1c part 1):
    /// the cache then holds what it held, so a byte admission would change
    /// nothing. `None` when it refuses; an existing entry is always
    /// answered.
    pub fn try_id(
        &mut self,
        at: u32,
        admit: impl FnMut(bool, Option<(u64, u64)>) -> bool,
    ) -> Option<usize> {
        self.slot_within(at, admit)
    }
    /// The entry of `at` when the hint page is `at`'s page and holds one
    /// (X86-NOCF-PERF): exactly `try_id`'s first answer, with no other
    /// state read or changed; `None` sends the caller to `try_id`.
    #[inline]
    pub fn hinted_id(&self, at: u32) -> Option<usize> {
        let page = self.pages.get(self.hint)?;
        if page.page != at >> 8 {
            return None;
        }
        page.id(at & 255)
    }
    fn slot_within(
        &mut self,
        at: u32,
        mut admit: impl FnMut(bool, Option<(u64, u64)>) -> bool,
    ) -> Option<usize> {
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
        let mut admitted = false;
        if self.pages.get(self.hint).is_none_or(|p| p.page != page) {
            let known = self.index.get(&page).map(|&id| id as usize);
            if known.is_none() {
                // A new page is made only for a new entry.
                let capacity = super::grown(self.pages.len(), self.pages.capacity());
                // The new page's place map and its first block come with it.
                let growth = self.entry_growth();
                let bytes =
                    self.held_with(self.entry_capacity + growth, capacity, self.pages.len() + 1);
                if !admit(true, Some((bytes + self.copied(growth, capacity), bytes))) {
                    return None;
                }
                admitted = true;
                self.pages.reserve_exact(capacity - self.pages.len());
            }
            self.previous = self.hint;
            self.hint = if let Some(id) = known {
                id
            } else {
                let id = self.pages.len();
                self.pages.push(Page::new(page));
                // Unreachable: one page per 256 RVAs of a u32.
                self.index
                    .insert(page, u32::try_from(id).expect("a page per 256 RVAs"));
                id
            };
        }
        let slot = at & 255;
        if let Some(id) = self.pages[self.hint].id(slot) {
            return Some(id);
        }
        // C1c lever 2: a page takes a new block of ids every `BLOCK`
        // entries; only then can the entry chunks grow.
        let block = self.pages[self.hint].needs_block();
        let growth = if block { self.entry_growth() } else { 0 };
        if !admitted {
            // C1c part 1: bytes are asked about only when the entry needs
            // room the cache does not hold yet.
            let bytes = (growth != 0).then(|| {
                let bytes = self.held_with(
                    self.entry_capacity + growth,
                    self.pages.capacity(),
                    self.pages.len(),
                );
                (bytes + self.copied(growth, self.pages.capacity()), bytes)
            });
            if !admit(false, bytes) {
                return None;
            }
        }
        let first = self.len;
        if block {
            if first == 0 {
                // A small image never pays for a whole chunk: the first one
                // starts at FIRST_CHUNK entries and doubles up to CHUNK.
                self.chunks.push(Vec::with_capacity(FIRST_CHUNK));
            } else if first.is_multiple_of(CHUNK) {
                self.chunks.push(Vec::with_capacity(CHUNK));
            } else if growth != 0 {
                self.chunks[0].reserve_exact(growth);
            }
            self.entry_capacity += growth;
            let mut unknown = Facts::invalid();
            unknown.len = u8::MAX;
            let new = Entry { facts: unknown };
            let chunk = &mut self.chunks[first / CHUNK];
            chunk.extend(std::iter::repeat_n(new, BLOCK));
            self.len += BLOCK;
        }
        self.entries += 1;
        // Unreachable: one entry per distinct RVA, at most X of them backed
        // and 2 X + 65,536 unbacked (the allowance; R4's starts, one per
        // node, come on top), with X below MAX_IMAGE_SIZE, and at most
        // `BLOCK - 1` ids unused per page: far below 2^32.
        let block = u32::try_from(first).expect("instruction/candidate bounded cache");
        Some(self.pages[self.hint].insert(slot, block))
    }
    /// The cached facts of entry `id` when it is decoded and memoised in
    /// this round (X86-NOCF-PERF): `memo(id)` and `known(id)` in one read.
    #[inline]
    pub fn memo_known(&self, id: usize) -> Option<Facts> {
        let facts = self.entry(id).facts;
        (u16::from(facts.memo) == self.round && facts.len != u8::MAX).then_some(facts)
    }
    /// The cached facts of entry `id`, once decoded.
    #[inline]
    pub fn known(&self, id: usize) -> Option<Facts> {
        let facts = self.entry(id).facts;
        (facts.len != u8::MAX).then_some(facts)
    }
    /// A test fixture's decode of entry `id`: an instruction of `len` bytes.
    #[cfg(test)]
    #[cfg(rdex_x86_lab)]
    pub fn set_len(&mut self, id: usize, len: u8) {
        let mut facts = Facts::invalid();
        facts.len = len;
        self.store(id, facts);
    }
    /// Store the decode facts of entry `id`, keeping its verdict bits and
    /// its memo stamp.
    #[inline]
    pub fn store(&mut self, id: usize, facts: Facts) {
        let entry = &mut self.entry_mut(id).facts;
        *entry = Facts {
            verdict: entry.verdict,
            memo: entry.memo,
            ..facts
        };
    }
    /// Start a walk (C1c lever 5): no page has its walk state yet, and the
    /// pool's blocks are free for it. Past `u32::MAX` walks, every page
    /// forgets its stamp and the count restarts.
    pub fn begin_walk(&mut self) {
        if self.walk == u32::MAX {
            for page in &mut self.pages {
                page.walk = 0;
            }
            self.walk = 0;
        }
        self.walk += 1;
        self.taken = 0;
    }
    /// The walk state of `at`, an RVA with an entry: its quarter's block in
    /// the pool, made when the current walk first meets the quarter. A new
    /// block that the pool has no room for grows it, when `admit` admits
    /// the bytes the cache holds while it grows and then; `Visit::Refused`
    /// when it refuses. The page is the hint when `id(at)` or `find(at)` was
    /// the last lookup; C1d part 4: checked in every build, and found when
    /// it is not. C1d2: `Visit::Missing` when `at` has no page, a broken
    /// invariant kept apart from the refusal.
    fn walk_slot(
        &mut self,
        at: u32,
        admit: impl FnOnce(u64, u64) -> bool,
    ) -> Result<WalkState, Visit> {
        let walk = self.walk;
        if self.pages.get(self.hint).is_none_or(|p| p.page != at >> 8)
            && self.hint_page(at).is_none()
        {
            return Err(Visit::Missing);
        }
        // The tests break the invariant here as a future caller would.
        if super::invariant_injected(super::Invariant::WalkStatePage) {
            return Err(Visit::Missing);
        }
        let hint = self.hint;
        let slot = (at & 255) as usize;
        let quarter = slot / QUARTER;
        let page = &mut self.pages[hint];
        if page.walk != walk {
            page.walk = walk;
            page.quarters = [NO_BLOCK; 4];
        }
        if page.quarters[quarter] == NO_BLOCK {
            if self.taken == self.pool.len() {
                if self.taken == self.pool.capacity() {
                    let capacity = (self.pool.capacity() * 2).max(4);
                    let now = self.held_now();
                    let after = now - pool_bytes(self.pool.capacity()) + pool_bytes(capacity);
                    if !admit(after + pool_bytes(self.pool.capacity()), after) {
                        return Err(Visit::Refused);
                    }
                    self.pool.reserve_exact(capacity - self.pool.len());
                }
                self.pool.push([0; QUARTER]);
            } else {
                self.pool[self.taken] = [0; QUARTER];
            }
            // Unreachable: blocks are at most one per fresh instruction of
            // a walk, fewer than MAX_FUNCTION_DECODE_BYTES.
            self.pages[hint].quarters[quarter] =
                u32::try_from(self.taken).expect("one-function walk bound");
            self.taken += 1;
        }
        Ok(WalkState {
            block: self.pages[hint].quarters[quarter],
            place: (slot % QUARTER) as u32,
        })
    }
    /// The word of a walk state.
    #[inline]
    fn state_mut(&mut self, state: WalkState) -> &mut u64 {
        &mut self.pool[state.block as usize][state.place as usize]
    }
    /// Record a visit of `at` in the current walk (C1c lever 5; its page is
    /// the hint): `Dominated` when an earlier visit of this walk dominates
    /// it, else whether it is the first and where its state is; `Refused`
    /// when the walk state could not grow within `admit`; `Missing` when
    /// `at` has no page.
    pub fn visit(
        &mut self,
        at: u32,
        dominates: u16,
        bit: u16,
        admit: impl FnOnce(u64, u64) -> bool,
    ) -> Visit {
        let at_state = match self.walk_slot(at, admit) {
            Ok(state) => state,
            Err(failed) => return failed,
        };
        let state = self.state_mut(at_state);
        let mask = *state as u16;
        if mask & dominates != 0 {
            return Visit::Dominated;
        }
        *state |= u64::from(bit);
        Visit::Made(mask == 0, at_state)
    }
    /// The geometry row a visit of the current walk recorded at `state`,
    /// `u32::MAX` when it has none (C1d part 4: read where the visit left
    /// it, with no second lookup).
    #[inline]
    pub fn geometry_of(&mut self, state: WalkState) -> u32 {
        let row = *self.state_mut(state) >> 16;
        if row == 0 { u32::MAX } else { row as u32 - 1 }
    }
    #[inline]
    pub fn set_geometry_of(&mut self, state: WalkState, position: usize) {
        // Unreachable: a walk's geometry holds one row per fresh instruction,
        // pushed only past the fresh-byte guard: fewer than 2^20 rows.
        let row = u32::try_from(position).expect("one-function instruction bound");
        let state = self.state_mut(state);
        *state = (*state & 0xffff) | ((u64::from(row) + 1) << 16);
    }
    /// The geometry row of `at` in the current walk, for the tests.
    #[cfg(test)]
    #[cfg(rdex_x86_lab)]
    fn geometry(&mut self, at: u32) -> u32 {
        self.walk_slot(at, |_, _| false)
            .map_or(u32::MAX, |state| self.geometry_of(state))
    }
    /// The pool's blocks, for the tests.
    #[cfg(test)]
    #[cfg(rdex_x86_lab)]
    fn pool_capacity(&self) -> usize {
        self.pool.capacity()
    }
}
