//! Immutable decode facts and a reused address map, independent of round memo
//! charging. A fact is 24 bytes, versus iced's full Instruction. Invalid decodes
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
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Facts {
    target: u64,
    displacement: u64,
    flags: u16,
    len: u8,
    flow: FlowControl,
    offsets: Offsets,
}
impl Facts {
    pub fn invalid() -> Self {
        Self {
            target: 0,
            displacement: 0,
            flags: 0,
            len: 0,
            flow: FlowControl::Next,
            offsets: Offsets::default(),
        }
    }
    pub fn from_raw(i: Instruction, o: ConstantOffsets) -> Self {
        let mut flags = 0;
        for (bit, value) in [
            matches!(i.op0_kind(), OpKind::NearBranch16 | OpKind::NearBranch32),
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
        ]
        .into_iter()
        .enumerate()
        {
            flags |= u16::from(value) << bit;
        }
        Self {
            target: i.near_branch_target(),
            displacement: i.memory_displacement64(),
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
    pub fn near_branch_target(self) -> u64 {
        self.target
    }
    pub fn memory_displacement64(self) -> u64 {
        self.displacement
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
    pub fn segment_prefix(self) -> Register {
        if self.flag(6) {
            Register::FS
        } else {
            Register::None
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
        assert_eq!(std::mem::size_of::<Facts>(), 24);
        assert_eq!(std::mem::size_of::<Entry>(), 48);
        for bytes in [
            vec![0xe8, 1, 0, 0, 0],
            vec![0xff, 0x24, 0x85, 0, 0x20, 0x40, 0],
            vec![0x64, 0xa1, 0, 0, 0, 0],
            vec![0xb8, 1, 2, 3, 4],
            vec![0x68, 1, 2, 3, 4],
            vec![0xf4],
        ] {
            let mut d = Decoder::with_ip(32, &bytes, 0x401000, DecoderOptions::NONE);
            let i = d.decode();
            let o = d.get_constant_offsets(&i);
            let f = Facts::from_raw(i, o);
            assert_eq!(f.len(), i.len());
            assert_eq!(f.flow_control(), i.flow_control());
            assert_eq!(f.offsets.immediate_offset(), o.immediate_offset());
            assert_eq!(f.offsets.displacement_size(), o.displacement_size());
            assert_eq!(f.memory_displacement64(), i.memory_displacement64());
        }
    }
}

/// Page-local ids avoid a hash lookup on every instruction or visit. Pages
/// contain four-byte ids; compact entries hold decode facts and generation
/// stamps. The hint is an index, never a pointer into a growing Vec. All pages
/// and entries come from observed RVAs, never declared image/section counts.
///
/// An entry is 48 bytes (asserted). Its count is bounded by the distinct
/// addresses decoded or visited, which the shared decode allowance and the
/// instruction-work bound already bound; a page is 1 KiB per 256 RVAs touched.
#[cfg_attr(any(test, rdex_x86_validation), derive(Clone))]
pub(super) struct Decoded {
    index: AddressMap<usize>,
    pages: Vec<(u32, Box<[u32; 256]>)>,
    hint: usize,
    entries: Vec<Entry>,
    /// The current decode-memo round. An entry is memoised in this round iff
    /// its stamp equals it: advancing the round expires every memo at once.
    round: u32,
    /// Linked node ids whose start entry was memoised in this round, each
    /// once (a stamp is set once per round). At most the linked nodes.
    node_memo: Vec<u32>,
}
impl Default for Decoded {
    fn default() -> Self {
        Self {
            index: AddressMap::default(),
            pages: Vec::new(),
            hint: 0,
            entries: Vec::new(),
            round: 1,
            node_memo: Vec::new(),
        }
    }
}
#[cfg_attr(any(test, rdex_x86_validation), derive(Clone))]
struct Entry {
    facts: Facts,
    generation: u32,
    geometry: u32,
    memo: u32,
    /// The node starting here once R4 linked it, else `u32::MAX`.
    node: u32,
    mask: u16,
}
impl Decoded {
    /// Expire every round memo; facts and walk stamps are kept.
    pub fn next_round(&mut self) {
        self.round += 1;
        self.node_memo.clear();
    }
    pub fn memo(&self, id: usize) -> bool {
        self.entries[id].memo == self.round
    }
    pub fn set_memo(&mut self, id: usize) {
        let entry = &mut self.entries[id];
        entry.memo = self.round;
        if entry.node != u32::MAX {
            self.node_memo.push(entry.node);
        }
    }
    /// Link a node to its start entry; true when that entry is already
    /// memoised in this round (that earlier memo was not logged for it).
    pub fn link(&mut self, id: usize, node: usize) -> bool {
        self.entries[id].node = u32::try_from(node).expect("candidate-bounded node id");
        self.memo(id)
    }
    pub fn take_node_memo(&mut self) -> Vec<u32> {
        std::mem::take(&mut self.node_memo)
    }
    pub fn id(&mut self, at: u32) -> usize {
        self.slot(at)
    }
    fn slot(&mut self, at: u32) -> usize {
        let page = at >> 8;
        if self.pages.get(self.hint).is_none_or(|p| p.0 != page) {
            self.hint = if let Some(&id) = self.index.get(&page) {
                id
            } else {
                let id = self.pages.len();
                self.pages.push((page, Box::new([0; 256])));
                self.index.insert(page, id);
                id
            };
        }
        let slot = (at & 255) as usize;
        let id = self.pages[self.hint].1[slot];
        if id != 0 {
            return id as usize - 1;
        }
        let id = self.entries.len();
        let mut unknown = Facts::invalid();
        unknown.len = u8::MAX;
        self.entries.push(Entry {
            facts: unknown,
            generation: 0,
            geometry: u32::MAX,
            memo: 0,
            node: u32::MAX,
            mask: 0,
        });
        self.pages[self.hint].1[slot] =
            u32::try_from(id + 1).expect("instruction/candidate bounded cache");
        id
    }
    pub fn facts(
        &mut self,
        id: usize,
        decode: impl FnOnce() -> Option<(Instruction, ConstantOffsets)>,
    ) -> Facts {
        let entry = &mut self.entries[id];
        if entry.facts.len == u8::MAX {
            entry.facts = decode().map_or_else(Facts::invalid, |(i, o)| Facts::from_raw(i, o));
        }
        entry.facts
    }
    pub fn visit(
        &mut self,
        at: u32,
        generation: u32,
        dominates: u16,
        bit: u16,
    ) -> Option<(bool, usize)> {
        let id = self.slot(at);
        let entry = &mut self.entries[id];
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
        Some((fresh, id))
    }
    pub fn geometry(&self, id: usize) -> u32 {
        self.entries[id].geometry
    }
    pub fn set_geometry(&mut self, id: usize, position: usize) {
        self.entries[id].geometry =
            u32::try_from(position).expect("one-function instruction bound");
    }
}
