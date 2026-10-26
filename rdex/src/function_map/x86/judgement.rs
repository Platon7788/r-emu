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

#[derive(Default)]
#[cfg_attr(any(test, rdex_x86_validation), derive(Clone))]
pub(super) struct Judgement {
    pub local: Vec<Option<Node>>,
    pub pending: Vec<u32>,
    pub data_slots: Vec<u32>,
}
impl Judgement {
    pub fn prepare(&mut self, nodes: &Nodes, support: &mut Support, stride: &mut Stride<'_, '_>) {
        self.local.resize_with(nodes.len(), || None);
        for at in self.pending.drain(..) {
            if stride.tick() {
                break;
            }
            if let Some(id) = nodes.id(at) {
                support.mark_dirty(id);
            }
        }
        for slot in self.data_slots.drain(..) {
            if stride.tick() {
                break;
            }
            for id in nodes.ids_in(slot, slot.saturating_add(4)) {
                support.mark_dirty(id);
            }
        }
    }
}
