//! Dependencies of the local pre-containment decision for node N:
//! * proposals to N (complete/cut, plus the existence of evidence);
//! * N's completed immutable body (self conflict, first bad instruction, cut);
//! * published data intervals covering N;
//! * EH4 and strong funclet labels for N and their lowest owner;
//! * R4's immutable instruction/IAT facts, with its original per-round shared
//!   byte/memo charges. R4 is deliberately still executed in RVA order.
//!
//! Reachability depends on incoming owners; support.rs invalidates its forward
//! closure separately for both support passes. Containment depends on active
//! owners, body geometry, non-call exceptions and the shared SCC allowance
//! 32*(V+E+1). That allowance/topology changes on admission, so the exact global
//! selector remains a conservative full pass; no cached final containment or
//! support refusal is ever mistaken for the local pre-selection decision.
use super::*;

/// What one node keeps here in every phase (C1b part 2, C1d part 2; the
/// rules are in `x86.rs`): its cached local judgement and its pending
/// address.
pub(super) const NODE_BYTES: u64 = vec_kept(std::mem::size_of::<Option<Node>>()) + vec_kept(4);
/// The largest element of the lists above (C1d part 2).
pub(super) const LARGEST_ELEMENT: u64 = std::mem::size_of::<Option<Node>>() as u64;

#[derive(Default)]
#[cfg_attr(all(rdex_x86_lab, any(test, rdex_x86_validation)), derive(Clone))]
pub(super) struct Judgement {
    pub local: Vec<Option<Node>>,
    pub pending: Vec<u32>,
    pub data_slots: Vec<u32>,
}
impl Judgement {
    /// Mark every journaled node dirty; false when a cancel stopped it. A
    /// journal entry leaves its list only once its mark is made, so a
    /// cancelled pass drops nothing (review L7): marks are idempotent and
    /// order-free, and what is left is still journaled.
    pub fn prepare(
        &mut self,
        nodes: &Nodes,
        support: &mut Support,
        stride: &mut Stride<'_, '_>,
    ) -> bool {
        self.local.resize_with(nodes.len(), || None);
        while let Some(&at) = self.pending.last() {
            if stride.tick() {
                return false;
            }
            self.pending.pop();
            if let Some(id) = nodes.id(at) {
                support.mark_dirty(id);
            }
        }
        while let Some(&slot) = self.data_slots.last() {
            if stride.tick() {
                return false;
            }
            self.data_slots.pop();
            for id in nodes.ids_in(slot, slot.saturating_add(4)) {
                support.mark_dirty(id);
            }
        }
        true
    }
}
