//! PE32 discovery: direct-call proposals, immutable rounds and union owners.
//!
//! Storage is linear in present code, charged decodes, relocations and
//! proposals. Owner intervals and compressed instruction runs replace the
//! laboratory's diagnostic per-byte maps. No file count reserves memory.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};

use iced_x86::{
    ConstantOffsets, Decoder, DecoderOptions, FlowControl, Instruction, Mnemonic, OpKind, Register,
};

use super::discovery::Budget;
use super::{Candidate, CandidateReason as Reason, Evidence};
use crate::cancel::{self, Checkpoint, Stride};
use crate::diagnostics::{self, Diagnostics, Refusal};
use crate::limits::{
    MAX_FUNCTION_DECODE_BYTES, MAX_SCOPE_RECORDS_PER_IMAGE, MAX_X86_JUMP_TABLE_ENTRIES,
    MAX_X86_PROMOTION_ROUNDS,
};
use crate::pe_image::PeImage;
use crate::pe_relocations::relocation_blocks;
use crate::pe_seh_x86::{self as seh, pointer};

#[derive(Clone, Default, PartialEq, Eq)]
struct Node {
    table: bool,
    accepted: bool,
    viable: bool,
    call: bool,
    reason: Option<Reason>,
}

struct Proposal {
    owner: u32,
    target: u32,
    site: u32,
    valid: bool,
    cut: bool,
}

#[derive(Clone, Copy)]
struct Run {
    lo: u32,
    hi: u32,
    tail: bool,
    weak: bool,
}

/// One byte per instruction (length in bits 0..3, strong/weak entry bits
/// above it), grouped into contiguous address runs. No per-body address set
/// survives a walk. Owner geometry is kept separately as intervals.
struct Instructions {
    lo: u32,
    hi: u32,
    lengths: Vec<u8>,
}

#[derive(Default)]
struct Body {
    owners: Vec<Run>,
    code: Vec<Instructions>,
    bad: Option<u32>,
    self_bad: Option<u32>,
    cut: bool,
    bytes: u64,
}

impl Body {
    fn cover(&mut self, lo: u32, hi: u32, tail: bool, weak: bool) {
        if let Some(last) = self.owners.last_mut()
            && last.hi == lo
            && last.tail == tail
            && last.weak == weak
        {
            last.hi = hi;
        } else {
            self.owners.push(Run { lo, hi, tail, weak });
        }
    }

    fn entry(&self, target: u32, flag: u8, checkpoint: &Checkpoint<'_>) -> bool {
        let i = self.code.partition_point(|run| run.hi <= target);
        let Some(run) = self.code.get(i).filter(|run| run.lo <= target) else {
            return false;
        };
        let mut at = run.lo;
        let mut stride = checkpoint.stride(cancel::PER_ITEM);
        for &length in &run.lengths {
            if stride.tick() {
                return false;
            }
            if at == target {
                return length & flag != 0;
            }
            at += u32::from(length & 15);
            if at > target {
                break;
            }
        }
        false
    }
}

/// Five bits per present executable byte: two-bit ownership (00 absent,
/// 01 tail, 10 owned, 11 data), instruction start, HIGHLOW site, round memo.
/// Holes do not allocate SizeOfImage bytes. Only attempted decodes in holes
/// need a sparse memo, bounded by the image decode budget.
struct Bits {
    runs: Vec<(u32, u32, Vec<[u64; 5]>)>,
    holes: BTreeSet<u32>,
}
impl Bits {
    fn new(image: &PeImage, checkpoint: &Checkpoint<'_>) -> Self {
        let mut runs = Vec::new();
        let mut stride = checkpoint.stride(cancel::PER_ITEM);
        for section in image.sections() {
            if !image.is_code_rva(section.rva) {
                continue;
            }
            for (at, bytes) in image
                .image()
                .stretches(section.rva as usize..section.end_rva() as usize)
            {
                if stride.tick() {
                    break;
                }
                // Chunk allocation so a large section cannot hide a long fill.
                for offset in (0..bytes.len()).step_by(64 * 1024) {
                    if stride.tick() {
                        break;
                    }
                    let len = (bytes.len() - offset).min(64 * 1024);
                    runs.push((
                        (at + offset) as u32,
                        (at + offset + len) as u32,
                        vec![[0; 5]; len.div_ceil(64)],
                    ));
                }
            }
        }
        runs.sort_unstable_by_key(|r| r.0);
        Self {
            runs,
            holes: BTreeSet::new(),
        }
    }
    fn get(&self, at: u32, bit: usize) -> bool {
        let i = self.runs.partition_point(|run| run.1 <= at);
        self.runs.get(i).is_some_and(|(lo, _, words)| {
            at >= *lo && {
                let n = (at - lo) as usize;
                words[n / 64][bit] & (1 << (n % 64)) != 0
            }
        }) || (bit == 4 && self.holes.contains(&at))
    }
    fn set(&mut self, at: u32, bit: usize) {
        let i = self.runs.partition_point(|run| run.1 <= at);
        if let Some((lo, hi, words)) = self.runs.get_mut(i)
            && *lo <= at
            && at < *hi
        {
            let n = (at - *lo) as usize;
            words[n / 64][bit] |= 1 << (n % 64);
        } else if bit == 4 {
            self.holes.insert(at);
        }
    }
    fn owner(&mut self, at: u32, tail: bool) {
        let i = self.runs.partition_point(|run| run.1 <= at);
        if let Some((lo, hi, words)) = self.runs.get_mut(i)
            && *lo <= at
            && at < *hi
        {
            let n = (at - *lo) as usize;
            let mask = 1 << (n % 64);
            let word = &mut words[n / 64];
            if word[1] & mask != 0 {
                return;
            } // owned or data already dominates
            if tail {
                word[0] |= mask;
            } else {
                word[0] &= !mask;
                word[1] |= mask;
            }
        }
    }
    fn round(&mut self, checkpoint: &Checkpoint<'_>) {
        let mut stride = checkpoint.stride(cancel::PER_ITEM);
        for (_, _, words) in &mut self.runs {
            for word in words {
                if stride.tick() {
                    return;
                }
                word[4] = 0;
            }
        }
        checkpoint.release(std::mem::take(&mut self.holes));
    }
}

pub(super) struct Output {
    pub accepted: Vec<(u32, u32)>,
    pub candidates: Vec<Candidate>,
    pub diagnostics: Diagnostics,
}

struct Engine<'a, 'c, 'p> {
    image: &'a PeImage,
    checkpoint: &'c Checkpoint<'p>,
    stride: Stride<'c, 'p>,
    budget: &'a mut Budget,
    nodes: BTreeMap<u32, Node>,
    bodies: BTreeMap<u32, Body>,
    proposals: Vec<Proposal>,
    first_sites: BTreeMap<u32, u32>,
    reloc: BTreeSet<u32>,
    has_reloc: bool,
    bits: Bits,
    data: Vec<(u32, u32)>,
    table_slots: BTreeSet<u32>,
    tables: HashMap<u32, Vec<u32>>,
    tables_seen: BTreeSet<u32>,
    iat: Option<Vec<(u32, u32)>>,
    scope: BTreeMap<u32, seh::ScopeRead>,
    cxx: BTreeMap<u32, Option<Vec<(u32, u32)>>>,
    anchors: BTreeMap<u32, Vec<u32>>,
    fs: BTreeMap<u32, bool>,
    eh4: BTreeMap<u32, u32>,
    funclets: BTreeMap<u32, u32>,
    scope_visits: u64,
    rounds: usize,
    max_table: usize,
    table_cuts: BTreeSet<u32>,
    demotions: [usize; 3],
    demoted_examples: BTreeSet<u32>,
    cycles: usize,
    residue: usize,
    capped: bool,
    rounds_cut: bool,
    graph_cut: bool,
    diagnostics: Diagnostics,
}

fn decode(image: &PeImage, at: u32) -> Option<(Instruction, ConstantOffsets)> {
    if !image.is_code_rva(at) {
        return None;
    }
    let end = (at as usize).saturating_add(15).min(image.image().len());
    let bytes = image.image().get(at as usize..end)?;
    let mut decoder = Decoder::with_ip(
        32,
        &bytes,
        image.base().saturating_add(u64::from(at)),
        DecoderOptions::NONE,
    );
    let instruction = decoder.decode();
    (!instruction.is_invalid()).then(|| (instruction, decoder.get_constant_offsets(&instruction)))
}
fn near(image: &PeImage, i: &Instruction) -> Option<u32> {
    if !matches!(i.op0_kind(), OpKind::NearBranch16 | OpKind::NearBranch32) {
        return None;
    }
    i.near_branch_target()
        .checked_sub(image.base())
        .and_then(|n| u32::try_from(n).ok())
}
fn data(ranges: &[(u32, u32)], at: u32) -> bool {
    let i = ranges.partition_point(|r| r.0 <= at);
    i > 0 && at < ranges[i - 1].1
}

impl Engine<'_, '_, '_> {
    fn instruction(&mut self, at: u32) -> Option<(Instruction, ConstantOffsets)> {
        if self.bits.get(at, 4) {
            return decode(self.image, at);
        }
        if self.budget.left < 15 {
            return None;
        }
        let result = decode(self.image, at);
        let cost = result.map_or(15, |(i, _)| i.len() as u64);
        self.budget.charge(cost);
        self.bits.set(at, 4);
        result
    }
    fn cxx_records(&mut self, table: u32) -> Vec<u32> {
        if !self.cxx.contains_key(&table) {
            let mut cut = false;
            let records = seh::func_info(
                self.image,
                &self.reloc,
                table,
                &mut self.scope_visits,
                &mut cut,
                self.checkpoint,
            );
            self.capped |= cut && self.scope_visits >= MAX_SCOPE_RECORDS_PER_IMAGE;
            self.cxx.insert(table, records);
        }
        let mut out = Vec::new();
        if let Some(records) = self.cxx.get(&table).and_then(Option::as_ref) {
            for &(_, target) in records {
                if self.stride.tick() {
                    break;
                }
                out.push(target);
            }
        }
        out
    }
    fn scope_records(&mut self, table: u32) -> Vec<u32> {
        if !self.scope.contains_key(&table) {
            let read = seh::eh4(
                self.image,
                &self.reloc,
                table,
                &mut self.scope_visits,
                self.checkpoint,
            );
            if read.cut {
                self.capped |= self.scope_visits >= MAX_SCOPE_RECORDS_PER_IMAGE;
            }
            self.scope.insert(table, read);
        }
        self.scope
            .get(&table)
            .map(|r| r.targets.clone())
            .unwrap_or_default()
    }
    fn facts(&mut self) {
        let mut referenced = BTreeSet::new();
        // Iteration by the next key avoids a duplicate relocation-site vector.
        let mut cursor = None;
        loop {
            let site = match cursor {
                None => self.reloc.first().copied(),
                Some(at) => self
                    .reloc
                    .range((std::ops::Bound::Excluded(at), std::ops::Bound::Unbounded))
                    .next()
                    .copied(),
            };
            let Some(site) = site else { break };
            cursor = Some(site);
            if self.stride.tick() || self.budget.left < 15 {
                break;
            }
            if !self.image.is_code_rva(site) {
                continue;
            }
            let Some(table) = pointer(self.image, site) else {
                continue;
            };
            if !self.image.sections().iter().any(|s| {
                s.rva <= table && table < s.end_rva() && s.characteristics & 0xa000_0000 == 0
            }) {
                continue;
            }
            for delta in 1..=11 {
                if self.stride.tick() {
                    return;
                }
                let Some(at) = site.checked_sub(delta) else {
                    continue;
                };
                if let Some((_, off)) = self.instruction(at)
                    && off.immediate_size() == 4
                    && off.immediate_offset() as u32 == delta
                {
                    referenced.insert(table);
                    break;
                }
            }
        }
        for table in referenced {
            if self.stride.tick() {
                return;
            }
            self.cxx_records(table);
            for target in self.scope_records(table) {
                if self.stride.tick() {
                    return;
                }
                self.eh4.entry(target).or_insert(table);
            }
        }
    }
    fn touches_fs(&mut self, start: u32) -> bool {
        if let Some(&yes) = self.fs.get(&start) {
            return yes;
        }
        let mut at = start;
        let mut yes = false;
        for _ in 0..64 {
            if self.stride.tick() {
                break;
            }
            let Some((i, _)) = self.instruction(at) else {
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
            let Some(next) = at.checked_add(i.len() as u32) else {
                break;
            };
            at = next;
        }
        self.fs.insert(start, yes);
        yes
    }
    fn is_iat(&mut self, slot: u32) -> bool {
        if self.iat.is_none() {
            let mut ranges = Vec::new();
            if let Ok(read) =
                crate::loader_written::loader_written_ranges_with(self.image, self.checkpoint)
            {
                for range in read {
                    if self.stride.tick() {
                        break;
                    }
                    if range.kind.name().contains("IAT") {
                        ranges.push((range.rva, range.rva.saturating_add(range.len)));
                    }
                }
            }
            self.iat = Some(super::discovery::merged_under(ranges, self.checkpoint));
        }
        self.iat.as_ref().is_some_and(|ranges| data(ranges, slot))
    }
    fn anchored(&mut self, at: u32, i: &Instruction, off: &ConstantOffsets) -> (Vec<u32>, bool) {
        if i.mnemonic() != Mnemonic::Push || off.immediate_size() != 4 {
            return (Vec::new(), false);
        }
        let site = at.saturating_add(off.immediate_offset() as u32);
        if !self.reloc.contains(&site) {
            return (Vec::new(), false);
        }
        let Some(target) = pointer(self.image, site) else {
            return (Vec::new(), false);
        };
        let next = at.saturating_add(i.len() as u32);
        if self.image.is_code_rva(target) && self.touches_fs(next) {
            if let Some(targets) = self.anchors.get(&target) {
                return (targets.clone(), true);
            }
            let mut targets = Vec::new();
            if let Some(thunk) =
                crate::pe_cxx_eh::x86_eh_thunk(&self.image.as_memory(), self.image.base(), target)
            {
                // B8 imm32 E9 is already byte-validated by x86_eh_thunk.
                // The relocation belongs at MOV+1; do not decode to test it.
                if target
                    .checked_add(thunk.mov_offset as u32)
                    .and_then(|n| n.checked_add(1))
                    .is_some_and(|site| self.reloc.contains(&site))
                {
                    targets = self.cxx_records(thunk.func_info_rva);
                }
            }
            self.anchors.insert(target, targets.clone());
            return (targets, true);
        }
        if !self.image.sections().iter().any(|s| {
            s.rva <= target && target < s.end_rva() && s.characteristics & 0xa000_0000 == 0
        }) {
            return (Vec::new(), false);
        }
        let Some((following, offsets)) = self.instruction(next) else {
            return (Vec::new(), false);
        };
        let callee = if following.flow_control() == FlowControl::Call {
            near(self.image, &following)
        } else if following.mnemonic() == Mnemonic::Push
            && offsets.immediate_size() == 4
            && self
                .reloc
                .contains(&(next.saturating_add(offsets.immediate_offset() as u32)))
        {
            pointer(
                self.image,
                next.saturating_add(offsets.immediate_offset() as u32),
            )
        } else {
            None
        };
        if callee.is_some_and(|c| self.touches_fs(c)) {
            (self.scope_records(target), false)
        } else {
            (Vec::new(), false)
        }
    }
    fn propose(&mut self, owner: u32, target: u32, site: u32) {
        if !self.image.is_code_rva(target) {
            return;
        }
        if !self.nodes.contains_key(&target) && self.nodes.len() >= self.budget.candidate_limit {
            self.capped = true;
            self.budget.candidates_capped = true;
            return;
        }
        let node = self.nodes.entry(target).or_default();
        if node.table {
            return;
        }
        self.first_sites
            .entry(target)
            .and_modify(|old| *old = (*old).min(site))
            .or_insert(site);
        if let Some(&owner) = self.eh4.get(&target) {
            node.call = true;
            node.reason = Some(Reason::ScopeFunclet { owner });
            return;
        }
        if let Some((i, _)) = self.instruction(target)
            && i.mnemonic() == Mnemonic::Jmp
            && i.len() == 5
            && let Some(destination) = near(self.image, &i)
        {
            if let Some(node) = self.nodes.get_mut(&target) {
                node.call = true;
                node.reason = Some(Reason::JumpThunkTarget {
                    target: destination,
                });
            }
            return;
        }
        self.proposals.push(Proposal {
            owner,
            target,
            site,
            valid: true,
            cut: false,
        });
    }

    fn walk(&mut self, start: u32, known: &BTreeSet<u32>) -> Body {
        let mut body = Body::default();
        let first_proposal = self.proposals.len();
        // tail-owned, after-call ownership, call-fall history, entry strength.
        let mut pending = vec![(start, false, false, false, true)];
        let mut visited: HashMap<u32, u16> = HashMap::new();
        let mut geometry: BTreeMap<u32, u8> = BTreeMap::new();
        let mut local = 0u64;
        while let Some((mut at, mut tail, mut weak, mut after_call, mut strong)) = pending.pop() {
            loop {
                if self.stride.tick() {
                    body.cut = true;
                    break;
                }
                if at != start && self.nodes.get(&at).is_some_and(|n| n.table) {
                    break;
                }
                if data(&self.data, at) || !self.image.is_code_rva(at) {
                    break;
                }
                let index = usize::from(tail) * 8
                    + usize::from(weak) * 4
                    + usize::from(after_call) * 2
                    + usize::from(!strong);
                let seen = visited.entry(at).or_default();
                const DOMINATES: [u16; 16] = [
                    1, 3, 5, 15, 17, 51, 85, 255, 257, 771, 1285, 3855, 4369, 13107, 21845, 65535,
                ];
                if *seen & DOMINATES[index] != 0 {
                    break;
                }
                let fresh = *seen == 0;
                *seen |= 1 << index;
                if fresh
                    && (local + 15 > u64::from(MAX_FUNCTION_DECODE_BYTES) || self.budget.left < 15)
                {
                    body.cut = true;
                    if self.budget.left < 15 {
                        self.budget.walks_not_made += 1;
                    } else {
                        self.budget.long_walks += 1;
                    }
                    break;
                }
                let Some((i, offsets)) = self.instruction(at) else {
                    if self.bits.get(at, 4) {
                        if strong {
                            body.bad.get_or_insert(at);
                        }
                    } else {
                        body.cut = true;
                    }
                    break;
                };
                let len = i.len() as u32;
                if fresh {
                    local += u64::from(len);
                }
                let Some(next) = at.checked_add(len) else {
                    body.bad.get_or_insert(at);
                    break;
                };
                let mut inconsistent = false;
                for site in at.saturating_sub(3)..next {
                    if !self.bits.get(site, 3) {
                        continue;
                    }
                    if !(site == at.saturating_add(offsets.immediate_offset() as u32)
                        && offsets.immediate_size() == 4)
                        && !(site == at.saturating_add(offsets.displacement_offset() as u32)
                            && offsets.displacement_size() == 4)
                    {
                        inconsistent = true;
                        break;
                    }
                }
                if inconsistent {
                    // S2 proposes only at calls: every call resets the local
                    // R9 region, so it contains no outstanding proposals.
                    if !after_call {
                        body.bad.get_or_insert(at);
                    }
                    break;
                }
                let flags = len as u8 | if weak { 0x20 } else { 0x10 };
                *geometry.entry(at).or_default() |= flags;
                body.cover(at, next, tail, weak);
                self.bits.set(at, 2);
                for byte in at..next {
                    if self.stride.tick() {
                        body.cut = true;
                        break;
                    }
                    self.bits.owner(byte, tail);
                }
                if i.mnemonic() == Mnemonic::Hlt {
                    break;
                }
                let (funclets, cxx) = self.anchored(at, &i, &offsets);
                for target in funclets {
                    if self.stride.tick() {
                        body.cut = true;
                        break;
                    }
                    if !cxx {
                        self.funclets
                            .entry(target)
                            .and_modify(|old| *old = (*old).min(start))
                            .or_insert(start);
                    }
                    pending.push((target, false, false, false, false));
                }
                match i.flow_control() {
                    FlowControl::Call => {
                        if let Some(target) = near(self.image, &i)
                            .filter(|t| *t != next && self.image.is_code_rva(*t))
                        {
                            self.propose(start, target, at);
                        }
                        weak = true;
                        after_call = true;
                        strong = false;
                        at = next;
                    }
                    FlowControl::IndirectCall => {
                        weak = true;
                        after_call = true;
                        strong = false;
                        at = next;
                    }
                    FlowControl::ConditionalBranch => {
                        if let Some(target) = near(self.image, &i) {
                            pending.push((target, tail, weak, after_call, false));
                        }
                        strong = false;
                        at = next;
                    }
                    FlowControl::UnconditionalBranch => {
                        let Some(target) = near(self.image, &i) else {
                            break;
                        };
                        if i.len() == 5 {
                            if known.contains(&target) {
                                break;
                            }
                            tail = true;
                        }
                        pending.push((target, tail, weak, after_call, false));
                        break;
                    }
                    FlowControl::IndirectBranch => {
                        let site = at.saturating_add(offsets.displacement_offset() as u32);
                        if i.memory_index_scale() == 4
                            && i.memory_index() != Register::None
                            && i.memory_base() == Register::None
                            && offsets.displacement_size() == 4
                            && self.reloc.contains(&site)
                            && let Some(table) = pointer(self.image, site)
                        {
                            self.tables_seen.insert(table);
                            if !self.tables.contains_key(&table) {
                                let mut targets = Vec::new();
                                for n in 0..MAX_X86_JUMP_TABLE_ENTRIES {
                                    if self.stride.tick() {
                                        body.cut = true;
                                        break;
                                    }
                                    let Some(slot) = table.checked_add(4 * n as u32) else {
                                        break;
                                    };
                                    if !self.reloc.contains(&slot) {
                                        break;
                                    }
                                    let Some(target) = pointer(self.image, slot)
                                        .filter(|&t| self.image.is_code_rva(t))
                                    else {
                                        break;
                                    };
                                    targets.push(target);
                                }
                                self.tables.insert(table, targets);
                            }
                            let targets = self.tables.get(&table).cloned().unwrap_or_default();
                            let entries = targets.len();
                            for (n, target) in targets.into_iter().enumerate() {
                                if self.stride.tick() {
                                    body.cut = true;
                                    break;
                                }
                                if let Some(slot) = table.checked_add(4 * n as u32) {
                                    self.table_slots.insert(slot);
                                }
                                pending.push((target, false, weak, after_call, false));
                            }
                            self.max_table = self.max_table.max(entries);
                            if entries == MAX_X86_JUMP_TABLE_ENTRIES
                                && table.checked_add(4 * entries as u32).is_some_and(|slot| {
                                    self.reloc.contains(&slot)
                                        && pointer(self.image, slot)
                                            .is_some_and(|r| self.image.is_code_rva(r))
                                })
                            {
                                self.table_cuts.insert(table);
                                body.cut = true;
                            }
                        }
                        break;
                    }
                    FlowControl::Next | FlowControl::XbeginXabortXend => at = next,
                    FlowControl::Return | FlowControl::Interrupt | FlowControl::Exception => break,
                }
            }
            if body.cut {
                break;
            }
        }
        let mut previous_end = None;
        for (at, flags) in geometry {
            if self.stride.tick() {
                body.cut = true;
                break;
            }
            let end = at.saturating_add(u32::from(flags & 15));
            if flags & 0x10 != 0 && body.self_bad.is_none() {
                if previous_end.is_some_and(|old| old > at) {
                    body.self_bad = Some(at);
                }
                previous_end = Some(end);
            }
            if let Some(last) = body.code.last_mut()
                && last.hi == at
            {
                last.hi = end;
                last.lengths.push(flags);
            } else {
                body.code.push(Instructions {
                    lo: at,
                    hi: end,
                    lengths: vec![flags],
                });
            }
        }
        body.bytes = local;
        if body.cut {
            for proposal in &mut self.proposals[first_proposal..] {
                if self.stride.tick() {
                    break;
                }
                proposal.cut = true;
            }
        }
        body
    }

    fn state(&mut self) -> Vec<(u32, Node)> {
        let mut out = Vec::new();
        for (&at, node) in &self.nodes {
            if self.stride.tick() {
                break;
            }
            out.push((at, node.clone()));
        }
        out
    }

    fn judge(&mut self) -> Vec<u32> {
        let mut evidence = BTreeSet::new();
        let mut rejected = BTreeMap::new();
        for proposal in &self.proposals {
            if self.stride.tick() {
                break;
            }
            if proposal.valid && !proposal.cut {
                evidence.insert(proposal.target);
            } else {
                rejected
                    .entry(proposal.target)
                    .or_insert(if !proposal.valid {
                        Reason::BodyInconsistent { at: proposal.site }
                    } else {
                        Reason::NotJudged
                    });
            }
        }
        for (&at, node) in &mut self.nodes {
            if self.stride.tick() {
                break;
            }
            if node.table || matches!(node.reason, Some(Reason::JumpThunkTarget { .. })) {
                continue;
            }
            node.reason = self
                .bodies
                .get(&at)
                .and_then(|b| b.self_bad)
                .map(|at| Reason::BodyInconsistent { at })
                .or_else(|| {
                    self.eh4
                        .get(&at)
                        .copied()
                        .map(|owner| Reason::ScopeFunclet { owner })
                })
                .or_else(|| data(&self.data, at).then_some(Reason::Data))
                .or_else(|| {
                    self.funclets
                        .get(&at)
                        .copied()
                        .map(|owner| Reason::ScopeFunclet { owner })
                })
                .or_else(|| {
                    self.bodies.get(&at).and_then(|b| {
                        b.bad
                            .map(|at| Reason::BodyInconsistent { at })
                            .or_else(|| b.cut.then_some(Reason::NotJudged))
                    })
                })
                .or_else(|| {
                    (!evidence.contains(&at))
                        .then(|| rejected.get(&at).copied())
                        .flatten()
                });
            node.accepted = node.reason.is_none() && evidence.contains(&at);
            if evidence.contains(&at) {
                node.call = true;
            }
        }
        let mut entries = Vec::new();
        for (&at, node) in &self.nodes {
            if self.stride.tick() {
                break;
            }
            if node.accepted && !node.table {
                entries.push(at);
            }
        }
        for at in entries {
            if self.stride.tick() {
                break;
            }
            let before = self.budget.decoded;
            let reason = if let Some((i, _)) = self.instruction(at) {
                if i.mnemonic() == Mnemonic::Jmp
                    && i.op0_kind() == OpKind::Memory
                    && i.memory_base() == Register::None
                    && i.memory_index() == Register::None
                {
                    i.memory_displacement64()
                        .checked_sub(self.image.base())
                        .and_then(|n| u32::try_from(n).ok())
                        .filter(|&slot| self.is_iat(slot))
                        .map(|iat_rva| Reason::ImportThunk { iat_rva })
                } else {
                    None
                }
            } else if self.budget.decoded != before || self.bits.get(at, 4) {
                Some(Reason::BodyInconsistent { at })
            } else {
                Some(Reason::NotJudged)
            };
            if let Some(reason) = reason
                && let Some(node) = self.nodes.get_mut(&at)
            {
                node.accepted = false;
                node.reason = Some(reason);
            }
        }
        for node in self.nodes.values_mut() {
            if self.stride.tick() {
                break;
            }
            node.viable = node.accepted;
        }
        self.demote();
        let mut next = Vec::new();
        for (&at, node) in &self.nodes {
            if self.stride.tick() {
                break;
            }
            if node.accepted && !self.bodies.contains_key(&at) {
                next.push(at);
            }
        }
        next
    }

    fn support(&mut self, graph: &BTreeMap<u32, BTreeSet<u32>>) -> usize {
        let mut reached = BTreeSet::new();
        let mut queue = VecDeque::new();
        let mut proposers: BTreeMap<u32, u32> = BTreeMap::new();
        for (&at, node) in &self.nodes {
            if self.stride.tick() {
                return 0;
            }
            if node.table {
                reached.insert(at);
                queue.push_back(at);
            }
        }
        for (&owner, targets) in graph {
            for &target in targets {
                if self.stride.tick() {
                    return 0;
                }
                proposers
                    .entry(target)
                    .and_modify(|old| *old = (*old).min(owner))
                    .or_insert(owner);
            }
        }
        while let Some(owner) = queue.pop_front() {
            if self.stride.tick() {
                return 0;
            }
            if let Some(targets) = graph.get(&owner) {
                for &target in targets {
                    if self.stride.tick() {
                        return 0;
                    }
                    if self.nodes.get(&target).is_some_and(|n| n.accepted) && reached.insert(target)
                    {
                        queue.push_back(target);
                    }
                }
            }
        }
        let mut count = 0;
        for (&at, node) in &mut self.nodes {
            if self.stride.tick() {
                break;
            }
            if node.accepted && !node.table && !reached.contains(&at) {
                node.accepted = false;
                node.reason = Some(Reason::ProposerDemoted {
                    proposer: proposers.get(&at).copied().unwrap_or(at),
                });
                self.demoted_examples.insert(at);
                if self.demoted_examples.len() > 4 {
                    self.demoted_examples.pop_last();
                }
                count += 1;
            }
        }
        // Surviving evidence comes only from surviving, complete proposers.
        let mut calls = BTreeSet::new();
        for p in &self.proposals {
            if self.stride.tick() {
                break;
            }
            if p.valid && !p.cut && self.nodes.get(&p.owner).is_some_and(|n| n.accepted) {
                calls.insert(p.target);
            }
        }
        for (&at, n) in &mut self.nodes {
            if self.stride.tick() {
                break;
            }
            if n.accepted && !n.table {
                n.call = calls.contains(&at);
            }
        }
        count
    }

    fn demote(&mut self) {
        self.demotions = [0; 3];
        self.demoted_examples.clear();
        self.residue = 0;
        self.cycles = 0;
        let mut support: BTreeMap<u32, BTreeSet<u32>> = BTreeMap::new();
        for p in &self.proposals {
            if self.stride.tick() {
                return;
            }
            if p.valid && !p.cut {
                support.entry(p.owner).or_default().insert(p.target);
            }
        }
        self.demotions[0] += self.support(&support);
        let mut live = BTreeSet::new();
        let mut tables = BTreeSet::new();
        for (&at, n) in &self.nodes {
            if self.stride.tick() {
                return;
            }
            if n.accepted {
                live.insert(at);
            }
            if n.table {
                tables.insert(at);
            }
        }
        let mut ownership: BTreeMap<(u32, u32), (bool, bool)> = BTreeMap::new();
        let mut spans = Vec::new();
        for (&owner, body) in &self.bodies {
            if self.stride.tick() {
                return;
            }
            if !live.contains(&owner) {
                continue;
            }
            for run in &body.owners {
                if self.stride.tick() {
                    return;
                }
                for (&target, node) in self.nodes.range(run.lo..run.hi) {
                    if self.stride.tick() {
                        return;
                    }
                    if target != owner && !node.table && live.contains(&target) {
                        ownership
                            .entry((owner, target))
                            .and_modify(|v| {
                                v.0 &= run.tail;
                                v.1 &= run.weak;
                            })
                            .or_insert((run.tail, run.weak));
                        if ownership.len() as u64 > self.budget.byte_limit {
                            self.graph_cut = true;
                            self.capped = true;
                            return;
                        }
                    }
                }
            }
            for run in &body.code {
                let mut at = run.lo;
                for &length in &run.lengths {
                    if self.stride.tick() {
                        return;
                    }
                    if length & 0x10 != 0 {
                        spans.push((at, length & 15, owner));
                    }
                    at += u32::from(length & 15);
                }
            }
        }
        let mut causes = BTreeMap::new();
        for ((owner, target), (tail, weak)) in ownership {
            if self.stride.tick() {
                return;
            }
            let call = self.nodes.get(&target).is_some_and(|n| n.call);
            if tail && call {
                continue;
            }
            if weak
                && (call
                    || !self
                        .bodies
                        .get(&owner)
                        .is_some_and(|b| b.entry(target, 0x20, self.checkpoint)))
            {
                continue;
            }
            causes.insert((owner, target), Reason::InsideBody { owner });
        }
        spans.sort_unstable();
        // A strong span refutes entries in its interior (R5), and a
        // misaligned walk which starts an instruction there (R6b). Weak
        // participants lend neither kind of conflict evidence.
        for &(at, len, owner) in &spans {
            if self.stride.tick() {
                return;
            }
            let end = at.saturating_add(u32::from(len));
            for (&target, n) in self.nodes.range(at.saturating_add(1)..end) {
                if self.stride.tick() {
                    return;
                }
                if target == owner || n.table || !live.contains(&target) {
                    continue;
                }
                let key = (owner, target);
                match causes.get(&key) {
                    Some(Reason::Overlap { instruction }) if *instruction >= at => {}
                    _ => {
                        causes.insert(key, Reason::Overlap { instruction: at });
                    }
                }
                if causes.len() as u64 > self.budget.byte_limit {
                    self.graph_cut = true;
                    self.capped = true;
                    return;
                }
            }
            let begin = spans.partition_point(|span| span.0 <= at);
            for &(bad, _, other) in &spans[begin..] {
                if bad >= end {
                    break;
                }
                if self.stride.tick() {
                    return;
                }
                if other == owner || tables.contains(&other) {
                    continue;
                }
                let key = (owner, other);
                match causes.get(&key) {
                    Some(Reason::Overlap { .. } | Reason::InsideBody { .. }) => {}
                    Some(Reason::BodyInconsistent { at }) if *at <= bad => {}
                    _ => {
                        causes.insert(key, Reason::BodyInconsistent { at: bad });
                    }
                }
                if causes.len() as u64 > self.budget.byte_limit {
                    self.graph_cut = true;
                    self.capped = true;
                    return;
                }
            }
        }
        let mut graph: BTreeMap<u32, BTreeSet<u32>> = BTreeMap::new();
        for &(owner, target) in causes.keys() {
            if self.stride.tick() {
                return;
            }
            graph.entry(owner).or_default().insert(target);
        }
        let (demoted, cycles, undecided) = containment(&live, &graph, &tables, self.checkpoint);
        self.cycles = cycles;
        if !undecided.is_empty() {
            self.capped = true;
            for at in undecided {
                if self.stride.tick() {
                    return;
                }
                if let Some(n) = self.nodes.get_mut(&at)
                    && !n.table
                {
                    n.accepted = false;
                    n.reason = Some(Reason::NotJudged);
                }
            }
        }
        let mut best: BTreeMap<u32, (u8, u32, Reason)> = BTreeMap::new();
        for ((owner, target), reason) in causes {
            if self.stride.tick() {
                return;
            }
            if !demoted.contains_key(&target)
                || demoted.contains_key(&owner)
                || !self.nodes.get(&owner).is_some_and(|n| n.accepted)
            {
                continue;
            }
            let rank = match reason {
                Reason::Overlap { .. } => 0,
                Reason::BodyInconsistent { .. } => 1,
                _ => 2,
            };
            let value = (rank, owner, reason);
            if best
                .get(&target)
                .is_none_or(|old| (rank, owner) < (old.0, old.1))
            {
                best.insert(target, value);
            }
        }
        for (target, owner) in demoted {
            if self.stride.tick() {
                return;
            }
            if let Some(n) = self.nodes.get_mut(&target) {
                n.accepted = false;
                n.reason = Some(
                    best.get(&target)
                        .map_or(Reason::InsideBody { owner }, |v| v.2),
                );
                self.demotions[1] += 1;
                self.demoted_examples.insert(target);
                if self.demoted_examples.len() > 4 {
                    self.demoted_examples.pop_last();
                }
            }
        }
        let mut before = BTreeSet::new();
        for (&at, node) in &self.nodes {
            if self.stride.tick() {
                return;
            }
            if node.accepted {
                before.insert(at);
            }
        }
        self.demotions[2] += self.support(&support);
        for (&owner, targets) in &graph {
            if self.stride.tick() {
                return;
            }
            if before.contains(&owner) && !self.nodes.get(&owner).is_some_and(|n| n.accepted) {
                for target in targets {
                    if self.stride.tick() {
                        return;
                    }
                    self.residue +=
                        usize::from(!self.nodes.get(target).is_some_and(|n| n.accepted));
                }
            }
        }
    }
}

/// Iterative source-SCC selection. A shared visit budget bounds repeated
/// scans, matching the frozen oracle's 32*(V+E+1); no recursion on file data.
fn source_component(
    live: &BTreeSet<u32>,
    graph: &BTreeMap<u32, BTreeSet<u32>>,
    stride: &mut Stride<'_, '_>,
    work: &mut u64,
) -> Option<u32> {
    let tick = |stride: &mut Stride<'_, '_>, work: &mut u64| {
        if *work == 0 {
            return true;
        }
        *work -= 1;
        stride.tick()
    };
    let mut reverse: BTreeMap<u32, Vec<u32>> = BTreeMap::new();
    for (&q, targets) in graph {
        if tick(stride, work) {
            return None;
        }
        if !live.contains(&q) {
            continue;
        }
        for &p in targets {
            if tick(stride, work) {
                return None;
            }
            if live.contains(&p) {
                reverse.entry(p).or_default().push(q);
            }
        }
    }
    let mut seen = BTreeSet::new();
    let mut order = Vec::new();
    for &root in live {
        if tick(stride, work) {
            return None;
        }
        if seen.contains(&root) {
            continue;
        }
        let mut stack = vec![(root, false)];
        while let Some((at, exit)) = stack.pop() {
            if tick(stride, work) {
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
            if let Some(targets) = graph.get(&at) {
                for &target in targets.iter().rev() {
                    if tick(stride, work) {
                        return None;
                    }
                    if live.contains(&target) && !seen.contains(&target) {
                        stack.push((target, false));
                    }
                }
            }
        }
    }
    let mut components = BTreeMap::new();
    let mut minima = Vec::new();
    for root in order.into_iter().rev() {
        if tick(stride, work) {
            return None;
        }
        if components.contains_key(&root) {
            continue;
        }
        let id = minima.len();
        let mut lowest = root;
        let mut stack = vec![root];
        while let Some(at) = stack.pop() {
            if tick(stride, work) {
                return None;
            }
            if components.contains_key(&at) {
                continue;
            }
            components.insert(at, id);
            lowest = lowest.min(at);
            if let Some(owners) = reverse.get(&at) {
                for &owner in owners {
                    if tick(stride, work) {
                        return None;
                    }
                    if !components.contains_key(&owner) {
                        stack.push(owner);
                    }
                }
            }
        }
        minima.push(lowest);
    }
    let mut incoming = vec![false; minima.len()];
    for (&q, targets) in graph {
        if tick(stride, work) {
            return None;
        }
        let Some(&from) = components.get(&q) else {
            continue;
        };
        for p in targets {
            if tick(stride, work) {
                return None;
            }
            if let Some(&to) = components.get(p)
                && from != to
            {
                incoming[to] = true;
            }
        }
    }
    minima
        .into_iter()
        .enumerate()
        .filter_map(|(id, at)| (!incoming[id]).then_some(at))
        .min()
}

fn containment(
    live: &BTreeSet<u32>,
    graph: &BTreeMap<u32, BTreeSet<u32>>,
    tables: &BTreeSet<u32>,
    checkpoint: &Checkpoint<'_>,
) -> (BTreeMap<u32, u32>, usize, BTreeSet<u32>) {
    let mut stride = checkpoint.stride(cancel::PER_ITEM);
    let mut remaining = BTreeSet::new();
    let mut incoming = BTreeMap::new();
    for &at in live {
        if stride.tick() {
            return (BTreeMap::new(), 0, live.clone());
        }
        remaining.insert(at);
        incoming.insert(at, 0usize);
    }
    let mut edges = 0u64;
    for targets in graph.values() {
        for target in targets {
            if stride.tick() {
                return (BTreeMap::new(), 0, remaining);
            }
            if let Some(n) = incoming.get_mut(target) {
                *n += 1;
            }
            edges += 1;
        }
    }
    let mut ready = BTreeSet::new();
    for (&at, &count) in &incoming {
        if stride.tick() {
            return (BTreeMap::new(), 0, remaining);
        }
        if count == 0 {
            ready.insert(at);
        }
    }
    let mut demoted = BTreeMap::new();
    let mut cycles = 0;
    let mut work = (live.len() as u64 + edges + 1).saturating_mul(32);
    while !remaining.is_empty() {
        if stride.tick() {
            break;
        }
        let owner = if let Some(at) = ready.pop_first() {
            if !remaining.contains(&at) {
                continue;
            }
            at
        } else {
            cycles += 1;
            let Some(at) = source_component(&remaining, graph, &mut stride, &mut work) else {
                break;
            };
            at
        };
        let mut remove = vec![owner];
        if let Some(targets) = graph.get(&owner) {
            for &target in targets {
                if stride.tick() {
                    break;
                }
                if target != owner && remaining.contains(&target) && !tables.contains(&target) {
                    demoted.entry(target).or_insert(owner);
                    remove.push(target);
                }
            }
        }
        for at in remove {
            if stride.tick() {
                break;
            }
            if !remaining.remove(&at) {
                continue;
            }
            ready.remove(&at);
            if let Some(targets) = graph.get(&at) {
                for target in targets {
                    if stride.tick() {
                        break;
                    }
                    if let Some(count) = incoming.get_mut(target) {
                        *count = count.saturating_sub(1);
                        if *count == 0 && remaining.contains(target) {
                            ready.insert(*target);
                        }
                    }
                }
            }
        }
    }
    for (&owner, targets) in graph {
        if stride.tick() {
            break;
        }
        if demoted.contains_key(&owner) || remaining.contains(&owner) {
            continue;
        }
        for target in targets {
            if stride.tick() {
                break;
            }
            if let Some(first) = demoted.get_mut(target) {
                *first = (*first).min(owner);
            }
        }
    }
    (demoted, cycles, remaining)
}

pub(super) fn discover(
    image: &PeImage,
    known: &BTreeSet<u32>,
    budget: &mut Budget,
    checkpoint: &Checkpoint<'_>,
) -> Output {
    discover_ordered(image, known, budget, checkpoint, false)
}

fn discover_ordered(
    image: &PeImage,
    known: &BTreeSet<u32>,
    budget: &mut Budget,
    checkpoint: &Checkpoint<'_>,
    reverse: bool,
) -> Output {
    let mut stride = checkpoint.stride(cancel::PER_ITEM);
    let mut nodes = BTreeMap::new();
    for &at in known {
        if stride.tick() {
            break;
        }
        nodes.insert(
            at,
            Node {
                table: true,
                accepted: true,
                ..Node::default()
            },
        );
    }
    let mut reloc = BTreeSet::new();
    let read = relocation_blocks(image);
    let readable = read.is_ok();
    let (blocks, notes) = read.unwrap_or_default();
    let degraded = notes
        .iter()
        .any(|n| Refusal::from(n.clone()).severity >= diagnostics::Severity::Degraded);
    for block in blocks {
        for (kind, offset) in block.entries {
            if stride.tick() {
                break;
            }
            if kind == 3
                && let Some(site) = block.page_rva.checked_add(u32::from(offset))
            {
                reloc.insert(site);
            }
        }
    }
    let has_reloc = readable
        && !degraded
        && !image.relocations_are_stripped()
        && image.data_directory(5).is_some()
        && !reloc.is_empty();
    let mut bits = Bits::new(image, checkpoint);
    for &site in &reloc {
        if stride.tick() {
            break;
        }
        bits.set(site, 3);
    }
    let mut e = Engine {
        image,
        checkpoint,
        stride,
        budget,
        nodes,
        bodies: BTreeMap::new(),
        proposals: Vec::new(),
        first_sites: BTreeMap::new(),
        reloc,
        has_reloc,
        bits,
        data: Vec::new(),
        table_slots: BTreeSet::new(),
        tables: HashMap::new(),
        tables_seen: BTreeSet::new(),
        iat: None,
        scope: BTreeMap::new(),
        cxx: BTreeMap::new(),
        anchors: BTreeMap::new(),
        fs: BTreeMap::new(),
        eh4: BTreeMap::new(),
        funclets: BTreeMap::new(),
        scope_visits: 0,
        rounds: 0,
        max_table: 0,
        table_cuts: BTreeSet::new(),
        demotions: [0; 3],
        demoted_examples: BTreeSet::new(),
        cycles: 0,
        residue: 0,
        capped: false,
        rounds_cut: false,
        graph_cut: false,
        diagnostics: Diagnostics::new(),
    };
    e.facts();
    let mut pending = Vec::new();
    for &at in known {
        if e.stride.tick() {
            break;
        }
        pending.push(at);
    }
    let mut converged = false;
    for round in 0..MAX_X86_PROMOTION_ROUNDS {
        if checkpoint.poll() || e.budget.left < 15 {
            break;
        }
        e.rounds = round + 1;
        if round != 0 {
            e.bits.round(checkpoint);
            checkpoint.release(std::mem::take(&mut e.tables));
        }
        let before = e.state();
        let mut boundaries = BTreeSet::new();
        for (&at, n) in &e.nodes {
            if e.stride.tick() {
                break;
            }
            if n.accepted
                || (n.viable
                    && e.bodies.contains_key(&at)
                    && matches!(
                        n.reason,
                        Some(Reason::InsideBody { .. } | Reason::Overlap { .. })
                    ))
            {
                boundaries.insert(at);
            }
        }
        let had_walks = !pending.is_empty();
        if reverse {
            pending.reverse();
        }
        for at in std::mem::take(&mut pending) {
            if e.stride.tick() {
                break;
            }
            let body = e.walk(at, &boundaries);
            e.bodies.insert(at, body);
        }
        let mut marks = Vec::new();
        for &slot in &e.table_slots {
            if e.stride.tick() {
                break;
            }
            marks.push((slot, slot.saturating_add(4)));
            for at in slot..slot.saturating_add(4) {
                e.bits.set(at, 0);
                e.bits.set(at, 1);
            }
        }
        e.data = super::discovery::merged_under(marks, checkpoint);
        pending = e.judge();
        let after = e.state();
        if !had_walks && pending.is_empty() && before == after {
            converged = true;
            break;
        }
        if e.budget.left < 15 || e.capped {
            break;
        }
    }
    e.rounds_cut = e.rounds == MAX_X86_PROMOTION_ROUNDS && !converged;
    for (&at, n) in &mut e.nodes {
        if e.stride.tick() {
            break;
        }
        if !n.table
            && ((e.graph_cut && n.accepted)
                || (e.bodies.get(&at).is_some_and(|b| b.cut) && n.reason.is_none())
                || (n.accepted && !e.bodies.contains_key(&at)))
        {
            n.accepted = false;
            n.reason = Some(Reason::NotJudged);
        }
    }
    let mut out = Output {
        accepted: Vec::new(),
        candidates: Vec::new(),
        diagnostics: Diagnostics::new(),
    };
    let mut reasons = BTreeMap::new();
    for (&at, n) in &e.nodes {
        if e.stride.tick() {
            break;
        }
        if n.table {
            continue;
        }
        let site = e.first_sites.get(&at).copied().unwrap_or(at);
        let reason = if n.accepted {
            domain_reason(image.machine(), e.has_reloc)
        } else {
            Some(n.reason.unwrap_or(Reason::NotJudged))
        };
        if let Some(reason) = reason {
            *reasons.entry(reason_label(reason)).or_insert(0usize) += 1;
            out.candidates.push(Candidate {
                start: at,
                evidence: vec![Evidence::DirectCall { site }],
                reason,
            });
        } else {
            out.accepted.push((at, site));
        }
    }
    e.notes(&out, reasons, converged);
    out.diagnostics = std::mem::take(&mut e.diagnostics);
    // Engine borrows image and budget; release its owned, large collections
    // through the checkpoint rather than retaining borrowed state there.
    checkpoint.release((
        e.bodies,
        e.proposals,
        e.nodes,
        e.bits,
        e.reloc,
        e.first_sites,
        e.data,
        e.table_slots,
        e.tables,
        e.tables_seen,
        e.iat,
        e.scope,
        e.cxx,
        e.anchors,
        e.fs,
        e.eh4,
        e.funclets,
        e.table_cuts,
    ));
    out
}

fn domain_reason(machine: u16, has_reloc: bool) -> Option<Reason> {
    if machine != 0x14c {
        Some(Reason::MachineNotI386)
    } else if !has_reloc {
        Some(Reason::NoRelocations)
    } else {
        None
    }
}

pub(super) fn reason_label(reason: Reason) -> &'static str {
    match reason {
        Reason::Unproven => "Unproven",
        Reason::InsideBody { .. } => "InsideBody",
        Reason::ProposerDemoted { .. } => "ProposerDemoted",
        Reason::ScopeFunclet { .. } => "ScopeFunclet",
        Reason::JumpThunkTarget { .. } => "JumpThunkTarget",
        Reason::ImportThunk { .. } => "ImportThunk",
        Reason::Overlap { .. } => "Overlap",
        Reason::BodyInconsistent { .. } => "BodyInconsistent",
        Reason::NotJudged => "NotJudged",
        Reason::NotInGuardTable => "NotInGuardTable",
        Reason::NoRelocations => "NoRelocations",
        Reason::MachineNotI386 => "MachineNotI386",
        Reason::Data => "Data",
    }
}

impl Engine<'_, '_, '_> {
    fn notes(&mut self, out: &Output, reasons: BTreeMap<&'static str, usize>, converged: bool) {
        if self.budget.long_walks > 0
            || self.budget.walks_not_made > 0
            || self.budget.candidates_capped
            || self.graph_cut
        {
            self.diagnostics.push(Refusal::degraded("function discovery", format!(
                "function discovery reached a ceiling: {} walk(s) cut at MAX_FUNCTION_DECODE_BYTES ({}), {} walk(s) not made or cut at image decode allowance {}; MAX_FUNCTION_CANDIDATES ({}){}; relation storage bound reached={}",
                self.budget.long_walks, MAX_FUNCTION_DECODE_BYTES, self.budget.walks_not_made,
                self.budget.byte_limit, self.budget.candidate_limit,
                if self.budget.candidates_capped { " candidates held (including table roots) and the rest dropped" } else { " not reached" }, self.graph_cut),
                diagnostics::FUNCTION_DISCOVERY_CEILING));
        }
        let mut walk_bytes = 0u64;
        for body in self.bodies.values() {
            if self.stride.tick() {
                return;
            }
            walk_bytes += body.bytes;
        }
        let mut failures = Vec::new();
        let mut records = 0u64;
        let mut reads = 0usize;
        let mut refused = 0usize;
        for (&table, read) in &self.scope {
            if self.stride.tick() {
                return;
            }
            records += u64::from(read.records);
            reads += usize::from(read.records != 0);
            refused += usize::from(read.refused);
            if read.refused && failures.len() < 4 {
                failures.push(format!(
                    "{table:#x}: {}",
                    read.failure.unwrap_or("record 0 refused")
                ));
            }
        }
        if reads > 0 {
            self.diagnostics.push(Refusal::note(
                "x86 scope tables",
                format!(
                    "{reads} anchored EH4 table(s), {records} record(s); {} total EH visits",
                    self.scope_visits
                ),
                diagnostics::X86_SCOPE_TABLE_READ,
            ));
        }
        if refused > 0 || self.scope_visits >= MAX_SCOPE_RECORDS_PER_IMAGE {
            self.diagnostics.push(Refusal::degraded("x86 scope tables",
                format!("{refused} anchor table(s) failed record 0/header; {} records charged, MAX_SCOPE_RECORDS_PER_IMAGE={MAX_SCOPE_RECORDS_PER_IMAGE}; first failures {failures:?}", self.scope_visits), diagnostics::X86_SCOPE_TABLE_REFUSED));
        }
        if !self.table_cuts.is_empty() {
            self.diagnostics.push(Refusal::degraded("x86 jump tables",
                format!("{} table(s) cut at MAX_X86_JUMP_TABLE_ENTRIES={MAX_X86_JUMP_TABLE_ENTRIES}; first {:?}", self.table_cuts.len(), self.table_cuts.first()), diagnostics::X86_JUMP_TABLE_CEILING));
        }
        if self.demotions != [0; 3] || self.cycles != 0 {
            self.diagnostics.push(Refusal::note("x86 discovery",
                format!("final demotions support/containment/recheck={:?}; first {:?}; mutual-containment components {}; residual pass-3 containers {}", self.demotions, self.demoted_examples, self.cycles, self.residue), diagnostics::X86_PROMOTION_DEMOTED));
        }
        if self.rounds_cut {
            self.diagnostics.push(Refusal::degraded("x86 discovery",
                format!("MAX_X86_PROMOTION_ROUNDS={MAX_X86_PROMOTION_ROUNDS} reached without an unchanged round"), diagnostics::X86_PROMOTION_ROUNDS_CEILING));
        }
        if !self.has_reloc {
            self.diagnostics.push(Refusal::degraded("x86 discovery",
                "No usable HIGHLOW relocation directory; no discovered entry is promoted (NoRelocations). A dump needs the directory from capture or its matched file.", diagnostics::X86_DISCOVERY_NO_RELOCATIONS));
        }
        self.diagnostics.push(Refusal::note("x86 discovery", format!(
            "{} rounds; witness={converged}; walk_bytes={walk_bytes}; {} DirectCall proposals; {} DirectCall starts promoted; candidates by reason {:?}; {} byte(s) decoded; {} unique jump tables, {} entry slots followed (maximum read {}), {} table cuts; ceilings: walk={}, image={}, candidates={}, scopes={}, rounds={}, relation storage={}; order independence is claimed only without cuts",
            self.rounds, self.proposals.len(), out.accepted.len(), reasons, self.budget.decoded,
            self.tables_seen.len(), self.table_slots.len(), self.max_table, self.table_cuts.len(),
            self.budget.long_walks, self.budget.walks_not_made, self.budget.candidates_capped,
            self.scope_visits >= MAX_SCOPE_RECORDS_PER_IMAGE, self.rounds_cut, self.graph_cut), diagnostics::X86_DISCOVERY_SUMMARY));
    }
}

#[cfg(test)]
mod tests;
