//! R4: every accepted non-table entry is decoded once per round, in RVA order,
//! under the shared per-round memo and decode allowance.
//!
//! The decision for one entry depends only on immutable facts (its decode and,
//! for `jmp [disp32]`, IAT membership) unless the allowance or the work bound
//! refuses it. Its charge is its length (15 when invalid) unless the round memo
//! already holds it. So with `n` entries whose unmemoised charges sum to `S'`,
//! when `left >= S' + 15` and `n` more work units fit, no entry can be refused:
//! every one is decoded, the allowance falls by exactly `S'`, and the decisions
//! are the cached verdicts. That closed form charges the identical amount; the
//! RVA-ordered loop runs whenever the condition does not hold.
//!
//! Membership is maintained from the R4 change journal, and the memoised part
//! of `S'` from the decode cache's per-round log of memoised node entries, so a
//! round costs O(changes + memo hits on entries + entries with a non-plain
//! verdict), not O(entries). Memo stamps the closed form would set are never
//! read again before the next round expires them, so it does not write them.
use super::*;

/// What one node keeps here in every phase (C1b part 2, C1d part 2; the
/// rules are in `x86.rs`): its row, and its place among the flagged
/// members.
pub(super) const NODE_BYTES: u64 =
    vec_kept(std::mem::size_of::<Row>()) + btree_more(4, std::mem::size_of::<usize>());
/// The largest element of the lists above (C1d part 2).
pub(super) const LARGEST_ELEMENT: u64 = std::mem::size_of::<Row>() as u64;

/// Per node id, 12 bytes; the count is bounded by the candidate cap.
#[derive(Clone, Copy)]
struct Row {
    /// Decode-cache entry of the node's start; `u32::MAX` until first needed.
    decode: u32,
    /// The `jmp [disp32]` slot RVA when `kind` is `Jump`.
    slot: u32,
    kind: Kind,
    /// Length, or 15 for an invalid decode: the unmemoised charge.
    charge: u8,
    member: bool,
}
impl Default for Row {
    fn default() -> Self {
        Self {
            decode: u32::MAX,
            slot: 0,
            kind: Kind::Plain,
            charge: 0,
            member: false,
        }
    }
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// No R4 refusal from a successful decode.
    Plain,
    /// `jmp [disp32]` without base or index: refused when the slot is an IAT.
    Jump,
    /// Invalid decode: R6(a) when decoding is allowed.
    Invalid,
}

#[derive(Default)]
#[cfg_attr(all(rdex_x86_lab, any(test, rdex_x86_validation)), derive(Clone))]
pub(super) struct Entries {
    rows: Vec<Row>,
    members: u64,
    charges: u64,
    /// Members whose verdict is not plain, by address. At most the members.
    flagged: BTreeMap<u32, usize>,
}

/// What R4 actually ticked: the cancel-stride units counted inside the
/// engine's stride across every R4 pass, and how many passes took the
/// closed form. A test compares these with a run forced to the ordered pass.
#[cfg(test)]
#[cfg(rdex_x86_lab)]
#[derive(Clone, Copy, Default)]
pub(super) struct Units {
    pub units: u64,
    pub closed: u64,
}
#[cfg(test)]
#[cfg(rdex_x86_lab)]
std::thread_local! {
    /// Test-only: take the RVA-ordered pass in every round.
    pub(super) static FORCE_ORDERED: Cell<bool> = const { Cell::new(false) };
}
#[cfg(test)]
#[cfg(rdex_x86_lab)]
fn force_ordered() -> bool {
    FORCE_ORDERED.with(Cell::get)
}
#[cfg(not(all(test, rdex_x86_lab)))]
fn force_ordered() -> bool {
    false
}

#[cfg(test)]
#[cfg(rdex_x86_lab)]
impl Entries {
    /// The bytes the rows hold, from their capacity (C1b part 2's per-kind
    /// test).
    pub fn retained_bytes(&self) -> u64 {
        (self.rows.capacity() * std::mem::size_of::<Row>()) as u64
    }
}

#[cfg(test)]
std::thread_local! {
    /// Test-only: the probe now running was asked by R4's own stride.
    pub(super) static OWN_ASK: Cell<bool> = const { Cell::new(false) };
}

/// One node of the pass, on the pass's own stride.
#[inline]
fn own_ask(asks: &mut Stride<'_, '_>) -> bool {
    #[cfg(test)]
    OWN_ASK.set(true);
    let cancelled = asks.tick();
    #[cfg(test)]
    OWN_ASK.set(false);
    cancelled
}

impl Engine<'_, '_, '_> {
    pub(super) fn r4(&mut self) {
        #[cfg(test)]
        #[cfg(rdex_x86_lab)]
        let before = self.stride.units;
        self.r4_pass();
        #[cfg(test)]
        #[cfg(rdex_x86_lab)]
        {
            self.probes.r4.units += self.stride.units - before;
        }
    }

    fn r4_pass(&mut self) {
        let mut linked = Vec::new();
        if self.checkpoint.was_cancelled() {
            return;
        }
        self.entries.rows.resize(self.nodes.len(), Row::default());
        // Its own stride: the engine's counts what the closed form below
        // reproduces. A round's changed nodes can each decode here: without
        // an ask this pass was 59 ms of chrome.dll's 623,178 nodes (task
        // X86-DUMP-BOUNDS fix round 5).
        let checkpoint = self.checkpoint;
        let mut asks = checkpoint.stride(cancel::PER_READ);
        for id in self.nodes.drain(nodes::R4) {
            if own_ask(&mut asks) {
                return;
            }
            let id = id as usize;
            let n = self.nodes.by_id(id);
            let member = n.accepted && !n.table;
            if member == self.entries.rows[id].member {
                continue;
            }
            let at = self.nodes.address(id);
            if member && self.entries.rows[id].decode == u32::MAX {
                // Through the allowance and the retained-bytes ceiling (C1):
                // refused, a named local cut, and this round is not kept.
                let Some(decode_id) = self.entry_id(at) else {
                    return;
                };
                let facts = self.decoded.known(decode_id).unwrap_or_else(|| {
                    let facts = self.decode_facts(at);
                    self.decoded.store(decode_id, facts);
                    facts
                });
                let (kind, slot) = match facts.result() {
                    None => (Kind::Invalid, 0),
                    Some((i, _)) => {
                        let slot = (i.mnemonic() == Mnemonic::Jmp
                            && i.op0_kind() == OpKind::Memory
                            && i.memory_base() == Register::None
                            && i.memory_index() == Register::None)
                            .then(|| i.memory_rva())
                            .flatten();
                        slot.map_or((Kind::Plain, 0), |slot| (Kind::Jump, slot))
                    }
                };
                let row = &mut self.entries.rows[id];
                row.decode = decode_id as u32;
                row.kind = kind;
                row.slot = slot;
                row.charge = if facts.len() == 0 {
                    15
                } else {
                    facts.len() as u8
                };
                // Memo events before the link were not logged for this node.
                if self.decoded.link(decode_id, id) {
                    linked.push(id);
                }
            }
            let row = &mut self.entries.rows[id];
            row.member = member;
            let charge = u64::from(row.charge);
            let flagged = row.kind != Kind::Plain;
            if member {
                self.entries.members += 1;
                self.entries.charges += charge;
                if flagged {
                    self.entries.flagged.insert(at, id);
                }
            } else {
                self.entries.members -= 1;
                self.entries.charges -= charge;
                self.entries.flagged.remove(&at);
            }
        }
        let mut memoised = 0;
        for id in self
            .decoded
            .take_node_memo()
            .into_iter()
            .map(|id| id as usize)
            .chain(linked)
        {
            let row = &self.entries.rows[id];
            if row.member {
                memoised += u64::from(row.charge);
            }
        }
        let charge = self.entries.charges - memoised;
        let n = self.entries.members;
        // The ordered pass ticks once per node and once per member entry.
        let ticks = (self.nodes.len() as u64).saturating_add(n);
        let work = &self.work;
        if work.cut.get()
            || work.instructions.get().saturating_add(n) > work.instruction_limit
            || self.budget.left < charge.saturating_add(15)
            || force_ordered()
        {
            self.r4_ordered();
            return;
        }
        // The closed form polls the cancel stride exactly as often as the
        // ordered pass would have: the same units, taken at once.
        #[cfg(test)]
        #[cfg(rdex_x86_lab)]
        {
            self.probes.r4.closed += 1;
        }
        if self
            .stride
            .tick_by(u32::try_from(ticks).unwrap_or(u32::MAX))
        {
            return;
        }
        work.instructions.set(work.instructions.get() + n);
        let charged = self.budget.charge(charge);
        debug_assert!(charged, "the condition above bounds the charge");
        if n != 0 {
            self.auxiliary_counts(Stage::R4, n, charge);
        }
        let flagged: Vec<_> = self
            .entries
            .flagged
            .iter()
            .map(|(&at, &id)| (at, id))
            .collect();
        for (at, id) in flagged {
            let row = self.entries.rows[id];
            let reason = match row.kind {
                Kind::Invalid => Some(Reason::BodyInconsistent { at }),
                Kind::Jump => self
                    .is_iat(row.slot)
                    .then_some(Reason::ImportThunk { iat_rva: row.slot }),
                Kind::Plain => None,
            };
            if let Some(reason) = reason {
                self.r4_refuse(id, reason);
            }
        }
    }

    fn r4_refuse(&mut self, id: usize, reason: Reason) {
        let node = self.nodes.by_id_mut(id);
        node.accepted = false;
        node.reason = Some(reason);
        node.rule = if matches!(reason, Reason::BodyInconsistent { .. }) {
            Some(Rule::R6a)
        } else {
            reason_rule(reason)
        };
    }

    /// The original RVA-ordered pass, for any round the closed form cannot
    /// prove free of a refusal.
    fn r4_ordered(&mut self) {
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
            let reason = if let Some((i, _)) = self.auxiliary(at, Stage::R4) {
                if i.mnemonic() == Mnemonic::Jmp
                    && i.op0_kind() == OpKind::Memory
                    && i.memory_base() == Register::None
                    && i.memory_index() == Register::None
                {
                    i.memory_rva()
                        .filter(|&slot| self.is_iat(slot))
                        .map(|iat_rva| Reason::ImportThunk { iat_rva })
                } else {
                    None
                }
            } else if self.work.cut.get() {
                // Checked before the memo bit: a work cut is never R6(a).
                Some(Reason::NotJudged)
            } else if self.budget.decoded != before
                || self
                    .decoded
                    .find(at)
                    .is_some_and(|id| self.decoded.memo(id))
            {
                Some(Reason::BodyInconsistent { at })
            } else {
                Some(Reason::NotJudged)
            };
            if let Some(reason) = reason
                && let Some(id) = self.nodes.id(at)
            {
                self.r4_refuse(id, reason);
            }
        }
    }
}
