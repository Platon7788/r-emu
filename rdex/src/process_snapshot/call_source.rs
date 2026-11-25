//! Fresh calls over a snapshot, never an implicit resume of its register state.
use super::{
    OriginSet, ProcessSnapshot, ProvenTeb, SnapshotMemory, SnapshotModule, TebWidth,
    ThreadViewRefusal,
};
use crate::{ModuleHit, ModuleInfo, ProcessArchitecture, ProcessTrait, process_trait::VmMemory};
use std::sync::Arc;

/// A source for [`FunctionExecutor::new`](crate::FunctionExecutor::new) with
/// an explicit thread, x86 world and accepted byte origins. Construct with
/// [`ProcessSnapshot::call_source`]; its TEB and memory cannot be mismatched.
///
/// This describes a **fresh call**: the executor supplies the call frame.
/// No captured registers, dynamic function tables or handle table are offered.
/// Module lookup exposes only modules classified in the selected world;
/// address-space reads follow [`ProcessSnapshot::memory_in`], not a module
/// allowlist. Each executor writes to its own copy-on-write overlay. Leave
/// zero-fill disabled to preserve failures on missing or rejected input.
///
/// For a captured-only minidump the source retains its protection evidence.
/// For captured-only pieces, the piece permissions are the input. A normalized
/// folder or a policy admitting non-captured bytes exposes **modelled** rights:
/// those rights govern emulation, but do not attest historical OS protection.
#[derive(Clone, Debug)]
pub struct SnapshotCallSource {
    teb: ProvenTeb,
    memory: Arc<SnapshotMemory>,
}

impl ProcessSnapshot {
    /// Bind the selected thread and memory for a fresh Win32 or Win64 call.
    /// Fails with the same proof requirements as [`Self::thread_memory`].
    pub fn call_source(
        &self,
        thread_id: u32,
        world: TebWidth,
        accept: OriginSet,
    ) -> Result<SnapshotCallSource, ThreadViewRefusal> {
        let (teb, mut memory) = self.thread_memory(thread_id, world, accept)?;
        if world == TebWidth::Bits32 {
            memory.below = memory.below.min(1u64 << 32);
        }
        Ok(SnapshotCallSource {
            teb,
            memory: Arc::new(memory),
        })
    }
}

impl SnapshotCallSource {
    fn snapshot(&self) -> &ProcessSnapshot {
        self.memory.snapshot()
    }
    fn visible(&self, m: &SnapshotModule) -> bool {
        m.world == Some(self.teb.width)
            && m.size != 0
            && (self.teb.width == TebWidth::Bits64
                || m.base < (1u64 << 32) && m.size <= (1u64 << 32) - m.base)
    }
    fn named(&self, name: &str) -> Option<&SnapshotModule> {
        if name.is_empty() {
            return None;
        }
        let mut hits = self.snapshot().modules_in(self.teb.width).filter(|m| {
            self.visible(m)
                && crate::minidump_loader::module_name_matches(
                    m.recorded_path.as_deref().unwrap_or(&m.name),
                    name,
                )
        });
        let first = hits.next()?;
        // Duplicate leaf names require an unambiguous recorded path.
        hits.next().is_none().then_some(first)
    }
    fn info(m: &SnapshotModule) -> ModuleInfo {
        ModuleInfo {
            name: m.name.clone(),
            base_address: m.base,
            size: m.size,
            path: m.recorded_path.clone(),
        }
    }
    fn clip(&self, start: u64, end: u64) -> Option<(u64, u64)> {
        let end = if self.teb.width == TebWidth::Bits32 {
            end.min(1u64 << 32)
        } else {
            end
        };
        (start < end).then_some((start, end))
    }
}
impl ProcessTrait for SnapshotCallSource {
    fn get_module_by_name(&self, name: &str) -> Option<ModuleInfo> {
        self.named(name).map(Self::info)
    }
    fn get_module_base_address(&self, name: &str) -> Option<u64> {
        self.named(name).map(|m| m.base)
    }
    fn list_modules(&self) -> Vec<ModuleInfo> {
        self.snapshot()
            .modules_in(self.teb.width)
            .filter(|m| self.visible(m))
            .map(Self::info)
            .collect()
    }
    fn find_module_for_address(&self, address: u64) -> Option<ModuleHit> {
        let modules = self.snapshot().modules();
        let i = modules
            .partition_point(|m| m.base <= address)
            .checked_sub(1)?;
        let m = &modules[i];
        (self.visible(m) && address < m.end()).then(|| ModuleHit {
            name: super::file_name_of(&m.name),
            base: m.base,
            offset: address - m.base,
        })
    }
    fn import_directory_appendix(&self, base: u64) -> Option<(u32, &[u8])> {
        self.snapshot()
            .module_at(base)
            .filter(|m| self.visible(m))?
            .producer_appendix()
    }
    fn create_memory(&self) -> anyhow::Result<VmMemory> {
        Ok(self.memory.clone())
    }
    fn get_architecture(&self) -> ProcessArchitecture {
        self.teb.width.layout().architecture()
    }
    fn get_teb_address(&self) -> anyhow::Result<u64> {
        Ok(self.teb.address)
    }
    fn teb_proof(&self) -> anyhow::Result<Option<ProvenTeb>> {
        Ok(Some(self.teb))
    }
    fn captured_ranges(&self) -> Vec<(u64, u64)> {
        self.snapshot()
            .captured_ranges()
            .iter()
            .filter_map(|&(s, e)| self.clip(s, e))
            .collect()
    }
    fn protections_are_synthetic(&self) -> bool {
        self.memory.accepts() != OriginSet::CURRENT
            || self.snapshot().inner.captured_rights.is_none()
    }
    fn guessed_protection_regions(&self) -> Vec<(u64, usize)> {
        if self.protections_are_synthetic() {
            return Vec::new();
        }
        self.snapshot()
            .inner
            .captured_rights
            .as_deref()
            .unwrap_or_default()
            .iter()
            .filter_map(|&(s, n)| {
                let (_, end) = self.clip(s, s.saturating_add(n as u64))?;
                Some((s, (end - s) as usize))
            })
            .collect()
    }
}
