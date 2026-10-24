//! X86-RECALL S1 laboratory. Compiled by funcpeval, never by the library.
//! Promotion, the serialized Candidate and the x64 path remain untouched.
//! This is Rust descent over rdex's readers, not the design's Python prototype.

use iced_x86::{Decoder, DecoderOptions, FlowControl, Instruction, Mnemonic, OpKind, Register};
use rdex::function_map::{Evidence, FunctionMap};
use rdex::limits::{
    MAX_DISCOVERY_DECODE_BYTES_PER_IMAGE, MAX_FUNCTION_CANDIDATES, MAX_FUNCTION_DECODE_BYTES,
    MAX_SCOPE_RECORDS_PER_IMAGE,
};
use rdex::pe_image::PeImage;
use rdex::pe_seeds::EntryKind;
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};

// S1 experimental ceilings, not promotion thresholds. The report records cuts
// and measured maxima; S2 must settle registry values before connecting this.
const MAX_ROUNDS: usize = 64;
const MAX_TABLE: usize = 1024;
const MAX_SCOPE: usize = 64;

#[derive(Clone, Copy, Debug)]
pub(super) struct Variant {
    pub name: &'static str,
    pub tail_all: bool,
    pub weak_after_call: bool,
    pub stop_any: bool,
    pub withhold_cf: bool,
    // Mutation seams: each has a named negative-control test.
    pub follow_jcc: bool,
    pub r9: bool,
    pub mark_data: bool,
    pub demote: bool,
    pub thunk_inheritance: bool,
    pub stop_tail: bool,
    pub reverse: bool,
    pub tail_as_owned: bool,
    pub bytes: Option<u64>,
    pub rounds: usize,
}

impl Default for Variant {
    fn default() -> Self {
        Self {
            name: "C",
            tail_all: false,
            weak_after_call: false,
            stop_any: false,
            withhold_cf: false,
            follow_jcc: true,
            r9: true,
            mark_data: true,
            demote: true,
            thunk_inheritance: true,
            stop_tail: true,
            reverse: false,
            tail_as_owned: false,
            bytes: None,
            rounds: MAX_ROUNDS,
        }
    }
}

pub(super) fn variants() -> Vec<Variant> {
    vec![
        Variant::default(),
        Variant {
            name: "tail-exempt-all",
            tail_all: true,
            ..Variant::default()
        },
        Variant {
            name: "after-call-weak",
            weak_after_call: true,
            ..Variant::default()
        },
        Variant {
            name: "tail-stop-any",
            stop_any: true,
            ..Variant::default()
        },
        Variant {
            name: "M5-no-CF-seeds",
            withhold_cf: true,
            ..Variant::default()
        },
    ]
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub(super) enum Source {
    DirectCall,
    RelocatedPointer,
    CodeImmediate,
    JumpThunkTarget,
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub(super) enum Reason {
    InsideBody(u32),
    ScopeFunclet(u32),
    JumpThunkTarget(u32),
    ImportThunk(u32),
    Overlap(u32),
    BodyInconsistent(u32),
    NotJudged,
    NotInGuardTable,
    NoRelocations,
    MachineNotI386,
    ProposerDemoted(u32),
    Data,
}

impl Reason {
    pub fn name(&self) -> &'static str {
        match self {
            Self::InsideBody(_) => "InsideBody",
            Self::ScopeFunclet(_) => "ScopeFunclet",
            Self::JumpThunkTarget(_) => "JumpThunkTarget",
            Self::ImportThunk(_) => "ImportThunk",
            Self::Overlap(_) => "Overlap",
            Self::BodyInconsistent(_) => "BodyInconsistent",
            Self::NotJudged => "NotJudged",
            Self::NotInGuardTable => "NotInGuardTable",
            Self::NoRelocations => "NoRelocations",
            Self::MachineNotI386 => "MachineNotI386",
            Self::ProposerDemoted(_) => "ProposerDemoted",
            Self::Data => "Data",
        }
    }
}

#[derive(Clone, Debug, Default)]
struct Node {
    table: bool,
    sources: BTreeSet<Source>,
    call_like: bool,
    accepted: bool,
    reason: Option<Reason>,
}

#[derive(Clone, Debug)]
struct Proposal {
    target: u32,
    site: u32,
    source: Source,
    call_like: bool,
    root: bool,
    valid: bool,
    cut: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Run {
    lo: u32,
    hi: u32,
    tail: bool,
    weak: bool,
}

#[derive(Default)]
struct Walk {
    runs: Vec<Run>,
    bad: Option<u32>,
    cut: bool,
}

impl Walk {
    fn cover(&mut self, lo: u32, hi: u32, tail: bool, weak: bool) {
        if let Some(last) = self.runs.last_mut()
            && last.hi == lo
            && last.tail == tail
            && last.weak == weak
        {
            last.hi = hi;
        } else {
            self.runs.push(Run { lo, hi, tail, weak });
        }
    }
}

/// Four independent bits per *present executable byte*: instruction starts,
/// instruction interiors, earlier-round data and HIGHLOW sites. No allocation
/// proportional to a hostile SizeOfImage; holes/zero fill are not allocated.
struct Bits {
    runs: Vec<(u32, u32, Vec<[u64; 4]>)>,
}
impl Bits {
    fn new(image: &PeImage) -> Self {
        let mut runs = Vec::new();
        for s in image.sections().iter().filter(|s| image.is_code_rva(s.rva)) {
            for (at, bytes) in image
                .image()
                .stretches(s.rva as usize..s.end_rva() as usize)
            {
                runs.push((
                    at as u32,
                    (at + bytes.len()) as u32,
                    vec![[0; 4]; bytes.len().div_ceil(64)],
                ));
            }
        }
        runs.sort_by_key(|r| r.0);
        Self { runs }
    }
    fn get(&self, at: u32, bit: usize) -> bool {
        let i = self.runs.partition_point(|r| r.1 <= at);
        self.runs.get(i).is_some_and(|(lo, _, words)| {
            at >= *lo && {
                let n = (at - lo) as usize;
                words[n / 64][bit] & (1 << (n % 64)) != 0
            }
        })
    }
    fn set(&mut self, at: u32, bit: usize) {
        let i = self.runs.partition_point(|r| r.1 <= at);
        if let Some((lo, hi, words)) = self.runs.get_mut(i)
            && at >= *lo
            && at < *hi
        {
            let n = (at - *lo) as usize;
            words[n / 64][bit] |= 1 << (n % 64);
        }
    }
    fn conflicts(&self) -> Vec<u32> {
        let mut out = Vec::new();
        for (lo, _, words) in &self.runs {
            for (i, word) in words.iter().enumerate() {
                let mut v = word[0] & word[1];
                while v != 0 {
                    let b = v.trailing_zeros();
                    out.push(lo + (i * 64) as u32 + b);
                    v &= v - 1;
                }
            }
        }
        out
    }
}

/// Every loop spends ticks through this cooperative checkpoint. The laboratory
/// uses a false callback; tests inject cancellation. S2 binds it to ReadOptions'
/// Checkpoint before this algorithm can become a FunctionMap door.
struct Checkpoint<'a> {
    asks: u64,
    ticks: u32,
    cancelled: bool,
    poll: &'a mut dyn FnMut() -> bool,
}
impl Checkpoint<'_> {
    fn tick(&mut self) -> bool {
        self.ticks += 1;
        if self.ticks >= 1024 {
            self.ticks = 0;
            self.asks += 1;
            self.cancelled |= (self.poll)();
        }
        self.cancelled
    }
}

pub(super) struct ResultSet {
    pub accepted: BTreeMap<u32, BTreeSet<Source>>,
    pub refused: BTreeMap<u32, Reason>,
    pub no_relocations_would_accept: BTreeSet<u32>,
    pub jump_demotions: BTreeSet<u32>,
    pub funclets: BTreeMap<u32, &'static str>,
    pub direct_targets: BTreeSet<u32>,
    pub cf: BTreeSet<u32>,
    pub branch_targets: BTreeSet<u32>,
    pub rounds: usize,
    pub decoded: u64,
    pub budget: u64,
    pub cut_walks: usize,
    pub capped: bool,
    pub cancelled: bool,
    pub asks: u64,
    pub max_table: usize,
    pub containment_cycles: usize,
    pub support_residue: usize,
}

fn decode(image: &PeImage, at: u32) -> Option<(Instruction, iced_x86::ConstantOffsets)> {
    if !image.is_code_rva(at) {
        return None;
    }
    let end = (at as usize).saturating_add(15).min(image.image().len());
    let bytes = image.image().get(at as usize..end)?;
    let mut d = Decoder::with_ip(
        32,
        &bytes,
        image.base() + u64::from(at),
        DecoderOptions::NONE,
    );
    let i = d.decode();
    (!i.is_invalid()).then(|| (i, d.get_constant_offsets(&i)))
}
fn pointer(image: &PeImage, site: u32) -> Option<u32> {
    let raw = image.image().read_array::<4>(site as usize)?;
    u64::from(u32::from_le_bytes(raw))
        .checked_sub(image.base())
        .and_then(|v| u32::try_from(v).ok())
}
fn near(image: &PeImage, i: &Instruction) -> Option<u32> {
    matches!(i.op0_kind(), OpKind::NearBranch16 | OpKind::NearBranch32)
        .then(|| {
            i.near_branch_target()
                .checked_sub(image.base())
                .and_then(|v| u32::try_from(v).ok())
        })
        .flatten()
}
fn in_data(ranges: &[(u32, u32)], at: u32) -> bool {
    let i = ranges.partition_point(|&(lo, _)| lo <= at);
    i != 0 && at < ranges[i - 1].1
}

fn merge_ranges(mut ranges: Vec<(u32, u32)>) -> Vec<(u32, u32)> {
    ranges.sort_unstable();
    let mut out: Vec<(u32, u32)> = Vec::new();
    for (lo, hi) in ranges {
        if lo >= hi {
            continue;
        }
        if let Some(last) = out.last_mut()
            && lo <= last.1
        {
            last.1 = last.1.max(hi);
        } else {
            out.push((lo, hi));
        }
    }
    out
}

struct Engine<'a, 'p> {
    image: &'a PeImage,
    variant: Variant,
    checkpoint: Checkpoint<'p>,
    nodes: BTreeMap<u32, Node>,
    walks: BTreeMap<u32, Walk>,
    proposals: Vec<Proposal>,
    reloc: BTreeSet<u32>,
    bits: Bits,
    data: Vec<(u32, u32)>,
    consumed: BTreeSet<u32>,
    cf: BTreeSet<u32>,
    has_cf: bool,
    has_reloc: bool,
    funclets: BTreeMap<u32, (u32, &'static str)>,
    scope_cache: HashMap<u32, Vec<(u32, &'static str)>>,
    fs_cache: HashMap<u32, bool>,
    scopes_read: u64,
    left: u64,
    decoded: u64,
    capped: bool,
    max_table: usize,
    direct_targets: BTreeSet<u32>,
    jump_refusals: BTreeSet<u32>,
    branch_targets: BTreeSet<u32>,
}

impl Engine<'_, '_> {
    fn propose(&mut self, mut p: Proposal) {
        let mut seen = BTreeSet::new();
        loop {
            if !self.image.is_code_rva(p.target) || !seen.insert(p.target) {
                break;
            }
            if !self.nodes.contains_key(&p.target) && self.nodes.len() >= MAX_FUNCTION_CANDIDATES {
                self.capped = true;
                break;
            }
            let node = self.nodes.entry(p.target).or_default();
            if node.table {
                break;
            }
            if let Some((i, _)) = decode(self.image, p.target)
                && i.mnemonic() == Mnemonic::Jmp
                && i.len() == 5
                && let Some(target) = near(self.image, &i)
            {
                node.reason = Some(Reason::JumpThunkTarget(target));
                node.sources.insert(p.source);
                p.target = target;
                p.source = Source::JumpThunkTarget;
                if !self.variant.thunk_inheritance {
                    p.valid = false;
                    p.call_like = false;
                    p.root = false;
                }
                continue;
            }
            self.proposals.push(p);
            break;
        }
    }

    fn touches_fs(&mut self, at: u32) -> bool {
        if let Some(&yes) = self.fs_cache.get(&at) {
            return yes;
        }
        let mut cursor = at;
        let mut yes = false;
        for _ in 0..64 {
            if self.checkpoint.tick() {
                break;
            }
            let Some((i, _)) = decode(self.image, cursor) else {
                break;
            };
            if i.segment_prefix() == Register::FS && i.memory_displacement64() == 0 {
                yes = true;
                break;
            }
            if !matches!(
                i.flow_control(),
                FlowControl::Next | FlowControl::Call | FlowControl::IndirectCall
            ) {
                break;
            }
            cursor += i.len() as u32;
        }
        self.fs_cache.insert(at, yes);
        yes
    }

    fn anchored(
        &mut self,
        at: u32,
        i: &Instruction,
        offsets: &iced_x86::ConstantOffsets,
    ) -> Vec<(u32, &'static str)> {
        if i.mnemonic() != Mnemonic::Push || offsets.immediate_size() != 4 {
            return Vec::new();
        }
        let site = at + offsets.immediate_offset() as u32;
        if !self.reloc.contains(&site) {
            return Vec::new();
        }
        let Some(target) = pointer(self.image, site) else {
            return Vec::new();
        };
        let next = at + i.len() as u32;
        // A C++ registration thunk must be pushed in a registration prologue,
        // not merely passed as an arbitrary callback: FS:[0] follows nearby.
        if self.image.is_code_rva(target) && self.touches_fs(next) {
            if let Some(cached) = self.scope_cache.get(&target) {
                return cached.clone();
            }
            let mut result = Vec::new();
            let memory = self.image.as_memory();
            if let Some(t) = rdex::pe_cxx_eh::x86_eh_thunk(&memory, self.image.base(), target)
                && let Ok(info) = rdex::pe_cxx_eh::read_func_info3(
                    &memory,
                    self.image.base(),
                    t.func_info_rva,
                    rdex::pe_cxx_eh::Layout::X86Absolute,
                )
            {
                for u in info.unwind_map {
                    if let Some(rva) = u.action.action_rva() {
                        result.push((rva, "C++ unwind"));
                    }
                }
                for t in info.try_blocks {
                    for h in t.handlers {
                        result.push((h.handler_rva, "C++ catch"));
                    }
                }
            }
            self.scope_cache.insert(target, result.clone());
            return result;
        }
        let Some(s) = self
            .image
            .sections()
            .iter()
            .find(|s| s.rva <= target && target < s.end_rva())
        else {
            return Vec::new();
        };
        if s.characteristics & 0xA000_0000 != 0 {
            return Vec::new();
        }
        let Some((following, off)) = decode(self.image, next) else {
            return Vec::new();
        };
        let callee = if following.flow_control() == FlowControl::Call {
            near(self.image, &following)
        } else if following.mnemonic() == Mnemonic::Push
            && off.immediate_size() == 4
            && self.reloc.contains(&(next + off.immediate_offset() as u32))
        {
            pointer(self.image, next + off.immediate_offset() as u32)
        } else {
            None
        };
        if !callee.is_some_and(|c| self.touches_fs(c)) {
            return Vec::new();
        }
        if let Some(cached) = self.scope_cache.get(&target) {
            return cached.clone();
        }
        let mut result = Vec::new();
        for n in 0..MAX_SCOPE {
            if self.checkpoint.tick() || self.scopes_read >= MAX_SCOPE_RECORDS_PER_IMAGE {
                break;
            }
            self.scopes_read += 1;
            let Some(at) = target.checked_add(16 + 12 * n as u32) else {
                break;
            };
            if at.checked_add(12).is_none_or(|end| end > s.end_rva()) {
                break;
            }
            let Some(bytes) = self.image.image().read_array::<12>(at as usize) else {
                break;
            };
            let level = u32::from_le_bytes(bytes[..4].try_into().unwrap());
            if level < 0xffff_fffe && level >= n as u32 {
                break;
            }
            let Some(handler) = pointer(self.image, at + 8).filter(|r| self.image.is_code_rva(*r))
            else {
                break;
            };
            if !self.reloc.contains(&(at + 8)) {
                break;
            }
            let filter = u32::from_le_bytes(bytes[4..8].try_into().unwrap());
            if filter != 0 {
                let Some(filter) =
                    pointer(self.image, at + 4).filter(|r| self.image.is_code_rva(*r))
                else {
                    break;
                };
                if !self.reloc.contains(&(at + 4)) {
                    break;
                }
                result.push((filter, "SEH filter"));
            }
            result.push((
                handler,
                if filter == 0 {
                    "SEH finally"
                } else {
                    "SEH handler"
                },
            ));
        }
        self.scope_cache.insert(target, result.clone());
        result
    }

    fn walk(&mut self, start: u32, known: &BTreeMap<u32, bool>) -> Walk {
        let mut walk = Walk::default();
        let begin_proposals = self.proposals.len();
        let mut pending = vec![(start, false, false)];
        // A per-walk visited lattice: revisiting with stronger ownership or
        // a call-free path must still propagate that stronger fact.
        let mut visited: HashMap<u32, u8> = HashMap::new();
        let mut decoded: HashMap<u32, (Instruction, iced_x86::ConstantOffsets)> = HashMap::new();
        let mut local = 0u64;
        while let Some((mut at, mut tail, mut weak)) = pending.pop() {
            let mut segment: Vec<usize> = Vec::new();
            loop {
                if self.checkpoint.tick() {
                    walk.cut = true;
                    break;
                }
                if at != start && self.nodes.get(&at).is_some_and(|n| n.table) {
                    break;
                }
                if in_data(&self.data, at) || !self.image.is_code_rva(at) {
                    break;
                }
                let state_index = (tail as usize) * 2 + weak as usize;
                let state = 1 << state_index;
                let seen = visited.entry(at).or_default();
                // owned/call-free dominates tail/after-call. Propagate a
                // stronger state when necessary, never a weaker duplicate.
                if *seen & [1, 3, 5, 15][state_index] != 0 {
                    break;
                }
                *seen |= state;
                let (i, offsets, fresh) = if let Some(&(i, offsets)) = decoded.get(&at) {
                    (i, offsets, false)
                } else if let Some((i, offsets)) = decode(self.image, at) {
                    (i, offsets, true)
                } else {
                    walk.bad.get_or_insert(at);
                    break;
                };
                let len = i.len() as u32;
                if fresh
                    && (local + u64::from(len) > u64::from(MAX_FUNCTION_DECODE_BYTES)
                        || self.left < u64::from(len))
                {
                    walk.cut = true;
                    break;
                }
                if fresh {
                    decoded.insert(at, (i, offsets));
                    local += u64::from(len);
                    self.left -= u64::from(len);
                    self.decoded += u64::from(len);
                }
                let next = at + len;
                let mut inconsistent = false;
                for b in at.saturating_sub(3)..next {
                    if !self.bits.get(b, 3) {
                        continue;
                    }
                    let immediate = b == at + offsets.immediate_offset() as u32
                        && offsets.immediate_size() == 4;
                    let displacement = b == at + offsets.displacement_offset() as u32
                        && offsets.displacement_size() == 4;
                    if !immediate && !displacement {
                        inconsistent = true;
                        break;
                    }
                }
                if self.variant.r9 && inconsistent {
                    for &p in &segment {
                        self.proposals[p].valid = false;
                    }
                    if !weak {
                        walk.bad.get_or_insert(at);
                    }
                    break;
                }
                // A rejected decode cannot refute another start's alignment.
                self.bits.set(at, 0);
                for b in at + 1..next {
                    self.bits.set(b, 1);
                }
                walk.cover(at, next, tail, weak);
                if i.mnemonic() == Mnemonic::Hlt {
                    break;
                }
                for (rva, kind) in self.anchored(at, &i, &offsets) {
                    self.funclets
                        .entry(rva)
                        .and_modify(|v| {
                            if start < v.0 {
                                *v = (start, kind);
                            }
                        })
                        .or_insert((start, kind));
                    pending.push((rva, false, false));
                }
                let first = self.proposals.len();
                if offsets.immediate_size() == 4
                    && matches!(i.mnemonic(), Mnemonic::Push | Mnemonic::Mov)
                {
                    let site = at + offsets.immediate_offset() as u32;
                    if self.reloc.contains(&site)
                        && let Some(target) = pointer(self.image, site)
                    {
                        self.propose(Proposal {
                            target,
                            site,
                            source: Source::CodeImmediate,
                            call_like: false,
                            root: false,
                            valid: true,
                            cut: false,
                        });
                    }
                }
                match i.flow_control() {
                    FlowControl::Call => {
                        if let Some(target) = near(self.image, &i)
                            .filter(|t| *t != next && self.image.is_code_rva(*t))
                        {
                            self.direct_targets.insert(target);
                            self.propose(Proposal {
                                target,
                                site: at,
                                source: Source::DirectCall,
                                call_like: true,
                                root: false,
                                valid: true,
                                cut: false,
                            });
                        }
                        segment.extend(first..self.proposals.len());
                        // Call fall-through starts a local R9 refusal region.
                        segment.clear();
                        weak = true;
                        at = next;
                    }
                    FlowControl::IndirectCall => {
                        segment.clear();
                        weak = true;
                        at = next;
                    }
                    FlowControl::ConditionalBranch => {
                        if let Some(target) = near(self.image, &i) {
                            self.branch_targets.insert(target);
                            if self.variant.follow_jcc {
                                pending.push((target, tail, weak));
                            }
                        }
                        segment.extend(first..self.proposals.len());
                        at = next;
                    }
                    FlowControl::UnconditionalBranch => {
                        let Some(target) = near(self.image, &i) else {
                            break;
                        };
                        self.branch_targets.insert(target);
                        if i.len() == 5 {
                            if self.variant.stop_tail
                                && known
                                    .get(&target)
                                    .is_some_and(|call| self.variant.stop_any || *call)
                            {
                                break;
                            }
                            tail = true;
                        }
                        pending.push((target, tail, weak));
                        break;
                    }
                    FlowControl::IndirectBranch => {
                        let site = at + offsets.displacement_offset() as u32;
                        if i.memory_index_scale() == 4
                            && i.memory_index() != Register::None
                            && i.memory_base() == Register::None
                            && offsets.displacement_size() == 4
                            && self.reloc.contains(&site)
                            && let Some(table) = pointer(self.image, site)
                        {
                            let mut entries = 0;
                            for n in 0..MAX_TABLE {
                                if self.checkpoint.tick() {
                                    walk.cut = true;
                                    break;
                                }
                                let Some(slot) = table.checked_add(4 * n as u32) else {
                                    break;
                                };
                                if !self.reloc.contains(&slot) {
                                    break;
                                }
                                let Some(target) = pointer(self.image, slot)
                                    .filter(|t| self.image.is_code_rva(*t))
                                else {
                                    break;
                                };
                                self.consumed.insert(slot);
                                entries += 1;
                                pending.push((target, false, weak));
                            }
                            self.max_table = self.max_table.max(entries);
                            if entries == MAX_TABLE
                                && table.checked_add(4 * entries as u32).is_some_and(|slot| {
                                    self.reloc.contains(&slot)
                                        && pointer(self.image, slot)
                                            .is_some_and(|r| self.image.is_code_rva(r))
                                })
                            {
                                walk.cut = true;
                            }
                            if entries != 0 && self.variant.mark_data {
                                self.consumed.insert(table);
                            }
                        }
                        break;
                    }
                    FlowControl::Next | FlowControl::XbeginXabortXend => {
                        segment.extend(first..self.proposals.len());
                        at = next;
                    }
                    FlowControl::Return | FlowControl::Interrupt | FlowControl::Exception => break,
                }
            }
            if walk.cut {
                break;
            }
        }
        if walk.cut {
            for p in &mut self.proposals[begin_proposals..] {
                p.cut = true;
            }
        }
        walk
    }

    fn relocated(&mut self, map: &FunctionMap) -> anyhow::Result<()> {
        let loader = merge_ranges(
            rdex::loader_written_ranges_for_oracle(self.image)?
                .into_iter()
                .map(|(_, at, len)| (at, at.saturating_add(len)))
                .collect(),
        );
        let mut data: Vec<(u32, u32)> = map
            .data()
            .iter()
            .map(|d| {
                (
                    d.start,
                    d.extent
                        .as_ref()
                        .map_or(d.start.saturating_add(1), |r| r.end),
                )
            })
            .collect();
        for n in 0..16 {
            if let Some((at, len)) = self.image.data_directory(n) {
                data.push((at, at.saturating_add(len)));
            }
        }
        let data = merge_ranges(data);
        let sites: Vec<u32> = self.reloc.iter().copied().collect();
        for site in sites {
            if self.checkpoint.tick() {
                break;
            }
            let Some(s) = self
                .image
                .sections()
                .iter()
                .find(|s| s.rva <= site && site < s.end_rva())
            else {
                continue;
            };
            if s.characteristics & 0xA000_0000 != 0 || in_data(&loader, site) {
                continue;
            }
            let Some(target) = pointer(self.image, site).filter(|t| self.image.is_code_rva(*t))
            else {
                continue;
            };
            let t = self
                .image
                .sections()
                .iter()
                .find(|s| s.rva <= target && target < s.end_rva())
                .unwrap();
            let end = t.rva.saturating_add(if t.virtual_size == 0 {
                t.raw_size
            } else {
                t.virtual_size
            });
            if target >= end
                || in_data(&data, target)
                || (target == t.rva
                    && site.checked_add(4).and_then(|s| pointer(self.image, s)) == Some(end))
            {
                continue;
            }
            self.propose(Proposal {
                target,
                site,
                source: Source::RelocatedPointer,
                call_like: false,
                root: true,
                valid: true,
                cut: false,
            });
        }
        Ok(())
    }

    fn eligible(&self, p: &Proposal) -> bool {
        p.valid
            && !p.cut
            && !(p.source == Source::RelocatedPointer && self.consumed.contains(&p.site))
            && (p.call_like || !self.has_cf || self.cf.contains(&p.target))
    }

    /// Edges are materialised by interval/range joins, not all pairs of starts.
    /// Output E is explicitly charged in complexity: overlapping owner runs
    /// can produce more edges than runs. Sorting/dedup is O(E log E).
    fn containment(&mut self) -> Vec<(u32, u32, bool)> {
        let mut ownership: BTreeMap<(u32, u32), (bool, bool)> = BTreeMap::new();
        for (&owner, walk) in &self.walks {
            for run in &walk.runs {
                for (&target, node) in self.nodes.range(run.lo..run.hi) {
                    if self.checkpoint.tick() {
                        return Vec::new();
                    }
                    if target == owner || node.table || !node.accepted {
                        continue;
                    }
                    ownership
                        .entry((owner, target))
                        .and_modify(|(tail, weak)| {
                            *tail &= run.tail;
                            *weak &= run.weak;
                        })
                        .or_insert((run.tail, run.weak));
                }
            }
        }
        let mut edges = Vec::new();
        for ((owner, target), (tail, weak)) in ownership {
            if self.checkpoint.tick() {
                break;
            }
            let node = &self.nodes[&target];
            // Union first, judgement second: owned dominates tail-owned and
            // a call-free path refutes "after-call-only". In particular a
            // mixed owned/tail byte is not a jump-entered demotion (Q-2).
            if tail && !self.variant.tail_as_owned && (node.call_like || self.variant.tail_all) {
                continue;
            }
            if weak && self.variant.weak_after_call && node.call_like {
                continue;
            }
            edges.push((owner, target, tail));
        }
        edges
    }

    fn judge(&mut self) -> Vec<u32> {
        let mut evidence: BTreeMap<u32, (BTreeSet<Source>, bool)> = BTreeMap::new();
        let mut rejected: BTreeMap<u32, Reason> = BTreeMap::new();
        for p in &self.proposals {
            if self.checkpoint.tick() {
                break;
            }
            if !self.eligible(p) {
                rejected.entry(p.target).or_insert(if !p.valid {
                    Reason::BodyInconsistent(p.site)
                } else if p.cut {
                    Reason::NotJudged
                } else if self.consumed.contains(&p.site) {
                    Reason::Data
                } else {
                    Reason::NotInGuardTable
                });
                continue;
            }
            let e = evidence.entry(p.target).or_default();
            e.0.insert(p.source);
            e.1 |= p.call_like;
        }
        for (target, (sources, call_like)) in evidence {
            let node = self.nodes.get_mut(&target).unwrap();
            if node.table {
                continue;
            }
            node.sources = sources;
            node.call_like = call_like;
            node.accepted = true;
            node.reason = None;
        }
        for (target, reason) in rejected {
            let node = self.nodes.get_mut(&target).unwrap();
            if !node.table && !node.accepted {
                node.reason = Some(reason);
            }
        }
        let edges = self.containment();
        for (owner, target, tail) in edges {
            if tail {
                self.jump_refusals.insert(target);
            }
            let n = self.nodes.get_mut(&target).unwrap();
            n.accepted = false;
            n.reason = Some(match n.reason {
                Some(Reason::InsideBody(old)) => Reason::InsideBody(old.min(owner)),
                _ => Reason::InsideBody(owner),
            });
        }
        let conflicts = self.bits.conflicts();
        for (&owner, walk) in &mut self.walks {
            if self.checkpoint.tick() {
                break;
            }
            for run in &walk.runs {
                let at = conflicts.partition_point(|&at| at < run.lo);
                if let Some(&bad) = conflicts.get(at).filter(|&&at| at < run.hi) {
                    walk.bad.get_or_insert(bad);
                }
            }
            if let Some(bad) = walk.bad
                && !self.nodes[&owner].table
            {
                let n = self.nodes.get_mut(&owner).unwrap();
                n.accepted = false;
                n.reason = Some(Reason::BodyInconsistent(bad));
            }
        }
        let mut pending = Vec::new();
        for (&at, n) in &mut self.nodes {
            if self.checkpoint.tick() {
                break;
            }
            if n.table {
                continue;
            }
            let reason = if in_data(&self.data, at) {
                Some(Reason::Data)
            } else if let Some(&(owner, _)) = self.funclets.get(&at) {
                Some(Reason::ScopeFunclet(owner))
            } else if self.bits.get(at, 1) {
                Some(Reason::Overlap(at))
            } else if let Some((i, _)) = decode(self.image, at) {
                if i.mnemonic() == Mnemonic::Jmp
                    && i.op0_kind() == OpKind::Memory
                    && i.memory_base() == Register::None
                    && i.memory_index() == Register::None
                {
                    let slot = i
                        .memory_displacement64()
                        .checked_sub(self.image.base())
                        .and_then(|v| u32::try_from(v).ok());
                    if slot.is_some_and(|r| map_iat(self.image, r)) {
                        slot.map(Reason::ImportThunk)
                    } else {
                        None
                    }
                } else {
                    None
                }
            } else {
                Some(Reason::BodyInconsistent(at))
            };
            if let Some(reason) = reason {
                n.accepted = false;
                n.reason = Some(reason);
            }
            if n.accepted && !self.walks.contains_key(&at) {
                pending.push(at);
            }
        }
        pending
    }

    fn support(&mut self, edges: &BTreeMap<u32, Vec<u32>>, roots: &BTreeSet<u32>) {
        let allowed: BTreeSet<u32> = self
            .nodes
            .iter()
            .filter_map(|(&at, n)| n.accepted.then_some(at))
            .collect();
        let reached = reachable(&allowed, edges, roots, &mut self.checkpoint);
        let mut proposers: BTreeMap<u32, u32> = BTreeMap::new();
        for (&q, ps) in edges {
            for &p in ps {
                proposers
                    .entry(p)
                    .and_modify(|v| *v = (*v).min(q))
                    .or_insert(q);
            }
        }
        for (&at, n) in &mut self.nodes {
            if self.checkpoint.tick() {
                break;
            }
            if n.accepted && !n.table && !reached.contains(&at) {
                n.accepted = false;
                let proposer = proposers.get(&at).copied().unwrap_or(at);
                n.reason = Some(Reason::ProposerDemoted(proposer));
            }
        }
    }

    fn final_demotion(&mut self) -> (BTreeSet<u32>, usize, usize) {
        let mut proposal_edges: BTreeMap<u32, Vec<u32>> = BTreeMap::new();
        let mut roots: BTreeSet<u32> = self
            .nodes
            .iter()
            .filter_map(|(&at, n)| n.table.then_some(at))
            .collect();
        let mut sites: BTreeMap<u32, Vec<u32>> = BTreeMap::new();
        for p in &self.proposals {
            if self.checkpoint.tick() {
                break;
            }
            if !self.eligible(p) {
                continue;
            }
            if p.root {
                roots.insert(p.target);
            } else {
                sites.entry(p.site).or_default().push(p.target);
            }
        }
        for (&owner, walk) in &self.walks {
            for run in &walk.runs {
                for (_, targets) in sites.range(run.lo..run.hi) {
                    if self.checkpoint.tick() {
                        break;
                    }
                    proposal_edges.entry(owner).or_default().extend(targets);
                }
            }
        }
        for edges in proposal_edges.values_mut() {
            edges.sort_unstable();
            edges.dedup();
        }
        self.support(&proposal_edges, &roots);
        let edges = self.containment();
        let mut graph: BTreeMap<u32, BTreeSet<u32>> = BTreeMap::new();
        let live: BTreeSet<u32> = self
            .nodes
            .iter()
            .filter_map(|(&at, n)| n.accepted.then_some(at))
            .collect();
        for &(q, p, _) in &edges {
            if live.contains(&q) && live.contains(&p) {
                graph.entry(q).or_default().insert(p);
            }
        }
        let tables = self
            .nodes
            .iter()
            .filter_map(|(&at, n)| n.table.then_some(at))
            .collect();
        let (demoted, cycles, undecided) = contain(&live, &graph, &tables, &mut self.checkpoint);
        if !undecided.is_empty() {
            self.capped = true;
            for at in undecided {
                if !self.nodes[&at].table {
                    let n = self.nodes.get_mut(&at).unwrap();
                    n.accepted = false;
                    n.reason = Some(Reason::NotJudged);
                }
            }
        }
        let mut jump = BTreeSet::new();
        let jump_edges: BTreeSet<(u32, u32)> = edges
            .iter()
            .filter_map(|&(q, p, tail)| tail.then_some((q, p)))
            .collect();
        for (at, owner) in demoted {
            if jump_edges.contains(&(owner, at)) {
                jump.insert(at);
            }
            let n = self.nodes.get_mut(&at).unwrap();
            n.accepted = false;
            n.reason = Some(Reason::InsideBody(owner));
        }
        let before: BTreeSet<u32> = self
            .nodes
            .iter()
            .filter_map(|(&at, n)| n.accepted.then_some(at))
            .collect();
        self.support(&proposal_edges, &roots);
        let residue = edges
            .iter()
            .filter(|&&(q, p, _)| {
                before.contains(&q) && !self.nodes[&q].accepted && !self.nodes[&p].accepted
            })
            .count();
        (jump, cycles, residue)
    }
}

fn map_iat(image: &PeImage, slot: u32) -> bool {
    // Includes delay slots through the existing loader-written reader.
    rdex::loader_written_ranges_for_oracle(image).is_ok_and(|ranges| {
        ranges.iter().any(|&(kind, at, len)| {
            kind.contains("IAT") && at <= slot && slot < at.saturating_add(len)
        })
    })
}

fn reachable(
    allowed: &BTreeSet<u32>,
    graph: &BTreeMap<u32, Vec<u32>>,
    roots: &BTreeSet<u32>,
    checkpoint: &mut Checkpoint<'_>,
) -> BTreeSet<u32> {
    let mut seen = BTreeSet::new();
    let mut todo = VecDeque::new();
    for &r in roots {
        if allowed.contains(&r) && seen.insert(r) {
            todo.push_back(r);
        }
    }
    while let Some(q) = todo.pop_front() {
        if checkpoint.tick() {
            break;
        }
        if let Some(ps) = graph.get(&q) {
            for &p in ps {
                if checkpoint.tick() {
                    break;
                }
                if allowed.contains(&p) && seen.insert(p) {
                    todo.push_back(p);
                }
            }
        }
    }
    seen
}

/// Deterministic containment decision. Zero-indegree nodes are kept and their
/// live children demoted; demoted owners lose their edges. If a cycle remains,
/// iterative SCCs pick a *source* component, then its lowest RVA. Repeat on the
/// remaining graph, including residual cycles (Q-3). No proposal SCC is used.
///
/// Without a work ceiling, K repeated SCC scans cost O(K*(V+E)), K<=V.
/// A single shared 32*(V+E+1) visit budget covers ALL repeated SCC scans,
/// including each scanned edge. Unresolved discovered nodes are NotJudged,
/// never silently kept. Thus repeated scans have O(V+E) visits in total;
/// BTreeMap/BTreeSet operations make the real time bound O((V+E) log V).
/// Removing one node is deliberately NOT offered as a linearity proof (Q-3).
fn contain(
    live: &BTreeSet<u32>,
    graph: &BTreeMap<u32, BTreeSet<u32>>,
    tables: &BTreeSet<u32>,
    checkpoint: &mut Checkpoint<'_>,
) -> (BTreeMap<u32, u32>, usize, BTreeSet<u32>) {
    let mut remaining = live.clone();
    let mut incoming: BTreeMap<u32, usize> = live.iter().map(|&v| (v, 0)).collect();
    for ps in graph.values() {
        for p in ps {
            *incoming.get_mut(p).unwrap() += 1;
        }
    }
    let mut ready: BTreeSet<u32> = incoming
        .iter()
        .filter_map(|(&p, &n)| (n == 0).then_some(p))
        .collect();
    let mut demoted = BTreeMap::new();
    let mut cycles = 0;
    let mut scc_work =
        (live.len() as u64 + graph.values().map(|v| v.len() as u64).sum::<u64>() + 1)
            .saturating_mul(32);
    while !remaining.is_empty() {
        if checkpoint.tick() {
            break;
        }
        let q = if let Some(q) = ready.pop_first() {
            if !remaining.contains(&q) {
                continue;
            }
            q
        } else {
            cycles += 1;
            let Some(q) = source_scc_min(&remaining, graph, checkpoint, &mut scc_work) else {
                break;
            };
            q
        };
        let mut remove = vec![q];
        if let Some(ps) = graph.get(&q) {
            for &p in ps {
                if p != q && remaining.contains(&p) && !tables.contains(&p) {
                    demoted.entry(p).or_insert(q);
                    remove.push(p);
                }
            }
        }
        for p in remove {
            if !remaining.remove(&p) {
                continue;
            }
            ready.remove(&p);
            if let Some(ps) = graph.get(&p) {
                for t in ps {
                    if checkpoint.tick() {
                        break;
                    }
                    let n = incoming.get_mut(t).unwrap();
                    *n -= 1;
                    if *n == 0 && remaining.contains(t) {
                        ready.insert(*t);
                    }
                }
            }
        }
    }
    // A lower-RVA container may become ready after a higher one already
    // demoted the target. The decision is final, but its witness must be the
    // lowest *surviving* owner, not the first processed owner.
    for (&owner, targets) in graph {
        if checkpoint.tick() {
            break;
        }
        if demoted.contains_key(&owner) || remaining.contains(&owner) {
            continue;
        }
        for target in targets {
            if checkpoint.tick() {
                break;
            }
            if let Some(first) = demoted.get_mut(target) {
                *first = (*first).min(owner);
            }
        }
    }
    (demoted, cycles, remaining)
}

fn graph_tick(checkpoint: &mut Checkpoint<'_>, work: &mut u64) -> bool {
    if *work == 0 {
        return true;
    }
    *work -= 1;
    checkpoint.tick()
}

fn source_scc_min(
    live: &BTreeSet<u32>,
    graph: &BTreeMap<u32, BTreeSet<u32>>,
    checkpoint: &mut Checkpoint<'_>,
    work: &mut u64,
) -> Option<u32> {
    // Iterative Kosaraju: hostile chains cannot exhaust the native stack.
    let mut seen = BTreeSet::new();
    let mut order = Vec::new();
    let mut reverse: BTreeMap<u32, Vec<u32>> = BTreeMap::new();
    for (&q, ps) in graph {
        if graph_tick(checkpoint, work) {
            return None;
        }
        if live.contains(&q) {
            for &p in ps {
                if graph_tick(checkpoint, work) {
                    return None;
                }
                if live.contains(&p) {
                    reverse.entry(p).or_default().push(q);
                }
            }
        }
    }
    for &q in live {
        if seen.contains(&q) {
            continue;
        }
        let mut stack = vec![(q, false)];
        while let Some((at, exit)) = stack.pop() {
            if graph_tick(checkpoint, work) {
                return None;
            }
            if exit {
                order.push(at);
                continue;
            }
            if !seen.insert(at) {
                continue;
            }
            stack.push((at, true));
            if let Some(ps) = graph.get(&at) {
                for &p in ps.iter().rev() {
                    if graph_tick(checkpoint, work) {
                        return None;
                    }
                    if live.contains(&p) && !seen.contains(&p) {
                        stack.push((p, false));
                    }
                }
            }
        }
    }
    let mut components = BTreeMap::new();
    let mut mins = Vec::new();
    for q in order.into_iter().rev() {
        if components.contains_key(&q) {
            continue;
        }
        let id = mins.len();
        let mut min = q;
        let mut stack = vec![q];
        while let Some(at) = stack.pop() {
            if graph_tick(checkpoint, work) {
                return None;
            }
            if components.contains_key(&at) {
                continue;
            }
            components.insert(at, id);
            min = min.min(at);
            if let Some(ps) = reverse.get(&at) {
                for &p in ps {
                    if graph_tick(checkpoint, work) {
                        return None;
                    }
                    if !components.contains_key(&p) {
                        stack.push(p);
                    }
                }
            }
        }
        mins.push(min);
    }
    let mut incoming = vec![false; mins.len()];
    for (&q, ps) in graph {
        if graph_tick(checkpoint, work) {
            return None;
        }
        if let Some(&a) = components.get(&q) {
            for p in ps {
                if graph_tick(checkpoint, work) {
                    return None;
                }
                if let Some(&b) = components.get(p)
                    && a != b
                {
                    incoming[b] = true;
                }
            }
        }
    }
    mins.into_iter()
        .enumerate()
        .filter_map(|(i, min)| (!incoming[i]).then_some(min))
        .min()
}

pub(super) fn run(
    image: &PeImage,
    map: &FunctionMap,
    variant: Variant,
    poll: &mut dyn FnMut() -> bool,
) -> anyhow::Result<ResultSet> {
    run_seeded(image, map, variant, poll, None)
}

fn run_seeded(
    image: &PeImage,
    map: &FunctionMap,
    variant: Variant,
    poll: &mut dyn FnMut() -> bool,
    seeds: Option<&BTreeSet<u32>>,
) -> anyhow::Result<ResultSet> {
    let code: u64 = image
        .sections()
        .iter()
        .filter(|s| image.is_code_rva(s.rva))
        .map(|s| u64::from(s.virtual_size.max(s.raw_size)))
        .sum();
    let budget = variant.bytes.unwrap_or(
        code.saturating_mul(4)
            .saturating_add(1 << 20)
            .min(MAX_DISCOVERY_DECODE_BYTES_PER_IMAGE),
    );
    let cf: BTreeSet<u32> = rdex::pe_load_config::read_guard_cf_function_table(image)?
        .iter()
        .map(|e| e.rva)
        .collect();
    let mut nodes = BTreeMap::new();
    for f in map.functions() {
        if variant.withhold_cf
            && f.evidence
                .iter()
                .all(|e| matches!(e, Evidence::Seed(EntryKind::GuardCfFunction { .. })))
        {
            continue;
        }
        nodes.insert(
            f.start,
            Node {
                table: true,
                accepted: true,
                ..Node::default()
            },
        );
    }
    if let Some(seeds) = seeds {
        nodes = seeds
            .iter()
            .map(|&at| {
                (
                    at,
                    Node {
                        table: true,
                        accepted: true,
                        ..Node::default()
                    },
                )
            })
            .collect();
    }
    let mut reloc = BTreeSet::new();
    let relocation_read = rdex::pe_relocations::relocation_blocks(image);
    let readable_reloc = relocation_read.is_ok();
    let (blocks, notes) = relocation_read.unwrap_or_default();
    for b in blocks {
        for (kind, offset) in b.entries {
            if kind == 3
                && let Some(site) = b.page_rva.checked_add(u32::from(offset))
            {
                reloc.insert(site);
            }
        }
    }
    let has_reloc = readable_reloc
        && !image.relocations_are_stripped()
        && image.data_directory(5).is_some()
        && !reloc.is_empty()
        && !notes
            .iter()
            .any(|n| rdex::Refusal::from(n.clone()).severity >= rdex::Severity::Degraded);
    let mut bits = Bits::new(image);
    for &site in &reloc {
        bits.set(site, 3);
    }
    let mut e = Engine {
        image,
        variant,
        checkpoint: Checkpoint {
            asks: 0,
            ticks: 0,
            cancelled: false,
            poll,
        },
        nodes,
        walks: BTreeMap::new(),
        proposals: Vec::new(),
        reloc,
        bits,
        data: Vec::new(),
        consumed: BTreeSet::new(),
        has_cf: !cf.is_empty(),
        cf,
        has_reloc,
        funclets: BTreeMap::new(),
        scope_cache: HashMap::new(),
        fs_cache: HashMap::new(),
        scopes_read: 0,
        left: budget,
        decoded: 0,
        capped: false,
        max_table: 0,
        direct_targets: BTreeSet::new(),
        jump_refusals: BTreeSet::new(),
        branch_targets: BTreeSet::new(),
    };
    e.relocated(map)?;
    let mut pending: Vec<u32> = e.nodes.keys().copied().collect();
    let mut rounds = 0;
    for round in 0..variant.rounds.min(MAX_ROUNDS) {
        if pending.is_empty() || e.checkpoint.cancelled {
            break;
        }
        rounds = round + 1;
        // Immutable snapshots: no in-round start/data publication.
        let known: BTreeMap<u32, bool> = e
            .nodes
            .iter()
            .filter_map(|(&at, n)| n.accepted.then_some((at, n.table || n.call_like)))
            .collect();
        if variant.reverse {
            pending.reverse();
        }
        for at in pending {
            if e.checkpoint.tick() {
                break;
            }
            let walk = e.walk(at, &known);
            e.walks.insert(at, walk);
        }
        if variant.mark_data {
            for &slot in &e.consumed {
                e.data.push((slot, slot.saturating_add(4)));
                for b in slot..slot.saturating_add(4) {
                    e.bits.set(b, 2);
                }
            }
            e.data.sort_unstable();
            let mut merged: Vec<(u32, u32)> = Vec::new();
            for (lo, hi) in e.data.drain(..) {
                if let Some(last) = merged.last_mut()
                    && lo <= last.1
                {
                    last.1 = last.1.max(hi);
                } else {
                    merged.push((lo, hi));
                }
            }
            e.data = merged;
        }
        pending = e.judge();
        if e.left == 0 || e.capped {
            break;
        }
    }
    // A candidate whose own walk could not finish was not fully judged.
    for (&at, walk) in &e.walks {
        if walk.cut && !e.nodes[&at].table {
            let node = e.nodes.get_mut(&at).unwrap();
            node.accepted = false;
            node.reason = Some(Reason::NotJudged);
        }
    }
    for (&at, node) in &mut e.nodes {
        if !node.table && node.accepted && !e.walks.contains_key(&at) {
            node.accepted = false;
            node.reason = Some(Reason::NotJudged);
        }
    }
    // Provisional R1 decisions must not let a demoted owner keep owning in
    // the final graph. Reconsider walked, otherwise structurally valid nodes
    // together, then perform support -> containment -> support. An unwalked
    // candidate is never silently upgraded without its R6 check.
    for (&at, n) in &mut e.nodes {
        if matches!(n.reason, Some(Reason::InsideBody(_)))
            && e.walks.get(&at).is_some_and(|w| !w.cut && w.bad.is_none())
        {
            n.accepted = true;
            n.reason = None;
        }
    }
    let (mut jump_demotions, containment_cycles, support_residue) = if variant.demote {
        e.final_demotion()
    } else {
        (BTreeSet::new(), 0, 0)
    };
    jump_demotions.extend(e.jump_refusals.iter().filter(|at| !e.nodes[at].accepted));
    let mut accepted = BTreeMap::new();
    let mut refused = BTreeMap::new();
    let mut no_relocations_would_accept = BTreeSet::new();
    for (&at, n) in &e.nodes {
        if n.table {
            continue;
        }
        if n.accepted {
            if image.machine() != 0x14c {
                refused.insert(at, Reason::MachineNotI386);
            } else if !e.has_reloc {
                no_relocations_would_accept.insert(at);
                refused.insert(at, Reason::NoRelocations);
            } else {
                accepted.insert(at, n.sources.clone());
            }
        } else {
            refused.insert(at, n.reason.clone().unwrap_or(Reason::NotJudged));
        }
    }
    Ok(ResultSet {
        accepted,
        refused,
        no_relocations_would_accept,
        jump_demotions,
        funclets: e
            .funclets
            .iter()
            .map(|(&at, &(_, kind))| (at, kind))
            .collect(),
        direct_targets: e.direct_targets,
        cf: e.cf,
        branch_targets: e.branch_targets,
        rounds,
        decoded: e.decoded,
        budget,
        cut_walks: e.walks.values().filter(|w| w.cut).count(),
        capped: e.capped,
        cancelled: e.checkpoint.cancelled,
        asks: e.checkpoint.asks,
        max_table: e.max_table,
        containment_cycles,
        support_residue,
    })
}

#[cfg(test)]
#[path = "x86_recall_tests.rs"]
mod tests;
