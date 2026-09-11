//! Fixtures shared by the unit tests of more than one module.
//!
//! It exists because the draw tests and the tracer tests need the same two
//! things — a `Clone` memory backing and a symbolizer that resolves nothing —
//! and a second copy of either would be a second opinion about what the tests
//! are running against.
//!
//! `#[cfg(test)]` only: nothing here ships.

use rdex::symbolizer::{ResolvedSymbol, Symbolizer};
use remu64::error::EmulatorError;
use remu64::memory::{MemoryRegion, MemoryRegionMut, MemoryRegionRef, MemoryTrait, Permission};
use remu64::{AccessKind, Result};

/// One fixed region of guest memory, and `Clone` — which `OwnedMemory` is not,
/// and the TUI requires because it snapshots the whole run.
#[derive(Clone)]
pub(crate) struct Ram(pub MemoryRegion);

impl MemoryTrait for Ram {
    fn find_region(&self, addr: u64) -> Option<MemoryRegionRef<'_>> {
        self.0.as_ref().contains(addr).then(|| self.0.as_ref())
    }

    fn find_region_mut(&mut self, addr: u64) -> Option<MemoryRegionMut<'_>> {
        if self.0.as_ref().contains(addr) {
            Some(self.0.as_mut())
        } else {
            None
        }
    }

    fn permissions(&self, addr: u64) -> Result<Permission> {
        if self.0.as_ref().contains(addr) {
            Ok(Permission::ALL)
        } else {
            Err(EmulatorError::UnmappedMemory {
                address: addr,
                size: 1,
                kind: AccessKind::Read,
            })
        }
    }

    fn map(&mut self, _addr: u64, _size: usize, _perms: Permission) -> Result<()> {
        Err(EmulatorError::InternalError("fixed layout".into()))
    }

    fn unmap(&mut self, _addr: u64, _size: usize) -> Result<()> {
        Err(EmulatorError::InternalError("fixed layout".into()))
    }

    fn protect(&mut self, _addr: u64, _size: usize, _perms: Permission) -> Result<()> {
        Err(EmulatorError::InternalError("fixed layout".into()))
    }
}

/// Resolves nothing, so a draw test sees the address fallbacks rather than a
/// symbol table it would have had to invent.
pub(crate) struct NoSymbolizer;

impl Symbolizer for NoSymbolizer {
    fn resolve_address(
        &mut self,
        _memory: &dyn MemoryTrait,
        _address: u64,
    ) -> Option<ResolvedSymbol<'_>> {
        None
    }
}
