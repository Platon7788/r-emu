//! Coupled test adapter for explicitly fixed, owned regions.
use remu64::memory::MemoryTrait;
use remu64::{EmulatorError, MaterializedRun, MemoryRegion, Result};
use std::num::NonZeroUsize;

/// In these fixtures the owned region map does not change during read. Ask
/// the actual fixture reader for bytes, not the selected region's slice.
pub fn stable_fixture_run<M: MemoryTrait + ?Sized>(
    backing: &M,
    regions: &[&MemoryRegion],
    addr: u64,
    dst: &mut [u8],
) -> Result<MaterializedRun> {
    if dst.is_empty() {
        return Ok(MaterializedRun::Unsupported);
    }
    let end = addr.checked_add(dst.len() as u64).ok_or_else(|| {
        EmulatorError::InvalidArgument("fixture materialization overflows".into())
    })?;
    let span = |boundary: u64| {
        NonZeroUsize::new((boundary.min(end) - addr) as usize)
            .expect("fixed fixture boundary must advance")
    };
    if let Some(region) = regions.iter().find(|region| region.contains(addr)) {
        let len = span(region.end());
        backing.read(addr, &mut dst[..len.get()])?;
        return Ok(MaterializedRun::Mapped {
            len,
            permissions: region.permissions,
        });
    }
    let next = regions
        .iter()
        .filter(|region| region.start() > addr)
        .map(|region| region.start())
        .min()
        .unwrap_or(end);
    Ok(MaterializedRun::Unmapped { len: span(next) })
}
