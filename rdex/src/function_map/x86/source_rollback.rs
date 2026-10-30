//! Transactional source publication beside the node publication journal.
use super::*;

pub(super) struct SourceRollback {
    sites: Vec<[u32; 3]>,
    inputs: Vec<u8>,
    stamps: Vec<sources::Publication>,
    roots: Vec<sources::Root>,
    ticks: [u8; 4],
    prefix: [usize; 4],
}
impl SourceRollback {
    pub fn capture(e: &mut Engine<'_, '_, '_>) -> Option<Self> {
        let n = e.nodes.len();
        let bytes = exact_block(e.first_sites.len(), 12)
            + exact_block(n, 1)
            + exact_block(n, 4)
            + exact_block(e.root_proposals.len(), std::mem::size_of::<sources::Root>());
        if !e.work.hold(Held::SourceRollback, bytes) {
            return None;
        }
        let mut inputs = Vec::with_capacity(n);
        inputs.extend_from_slice(&e.source_inputs);
        inputs.resize(n, 0);
        let mut stamps = Vec::with_capacity(n);
        stamps.extend_from_slice(&e.source_stamps);
        stamps.resize(n, sources::Publication::default());
        Some(Self {
            sites: e.first_sites.clone(),
            inputs,
            stamps,
            roots: e.root_proposals.clone(),
            ticks: e.source_ticks,
            prefix: e.source_prefix,
        })
    }
    pub fn restore(self, e: &mut Engine<'_, '_, '_>) {
        e.first_sites = self.sites;
        e.source_inputs = self.inputs;
        e.source_stamps = self.stamps;
        e.root_proposals = self.roots;
        e.forget_tail_roots();
        e.release_tail_memo();
        e.source_ticks = self.ticks;
        e.source_prefix = self.prefix;
    }
}
