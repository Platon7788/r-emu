//! The data each thread has its own copy of (`thread_local`), laid out as Windows'
//! loader does it. A C++ function with a static variable uses it too.

use remu64::memory::MemoryTrait;
use remu64::{EmulatorError, Result};

use super::{GuestEngine, WinEnvState};
use crate::pe_image::TlsDirectory;

/// Where one module's copy is, or `None` when it has no room or no contents.
fn copy(
    engine: &mut GuestEngine,
    state: &mut WinEnvState,
    module: &TlsDirectory,
) -> Result<Option<u64>> {
    // Bits 20 to 23 are the alignment's power of two and one more.
    let align = 1
        << (module.characteristics >> 20 & 0xF)
            .saturating_sub(1)
            .max(4);
    let Some(size) = module.template_size() else {
        return Ok(None);
    };
    let Some(at) = state.heap.allocate(engine, size + align, true)? else {
        return Ok(None);
    };
    let at = at.next_multiple_of(align);
    let mut page = [0; 0x1000];
    let raw = module.raw_data_end - module.raw_data_start;
    for offset in (0..raw).step_by(page.len()) {
        let part = &mut page[..(raw - offset).min(0x1000) as usize];
        match engine.memory.read(module.raw_data_start + offset, part) {
            Ok(()) => {}
            Err(error @ EmulatorError::BudgetExhausted { .. }) => return Err(error),
            Err(_) => return Ok(None),
        }
        engine.memory.write(at + offset, part)?;
    }
    Ok(Some(at))
}

fn write_index(engine: &mut GuestEngine, address: u64, index: u32) -> Result<()> {
    match engine.memory.write_code(address, &index.to_le_bytes()) {
        Err(error @ EmulatorError::BudgetExhausted { .. }) => Err(error),
        // A directory may name no usable index location. Keep tolerating
        // that, but never treat running out of host payload as optional.
        _ => Ok(()),
    }
}

/// Give the thread at `teb` its copies for `modules`: their first addresses and
/// directories. The program, at `program`, may be in a captured process that has them,
/// and then the answer is `false`.
pub(crate) fn install(
    engine: &mut GuestEngine,
    state: &mut WinEnvState,
    teb: u64,
    program: u64,
    modules: &[(u64, TlsDirectory)],
) -> Result<bool> {
    let layout = state.teb_layout;
    let width = layout.pointer_bytes();
    // `ThreadLocalStoragePointer` is before the pointer to the PEB.
    let pointer = layout.peb(teb) - width;
    let mut known = [0; 8];
    engine.memory.read(pointer, &mut known[..width as usize])?;
    if known != [0; 8] {
        if modules.iter().any(|(base, _)| *base != program) {
            return Err(EmulatorError::InvalidArgument(
                "a library with thread-local data cannot join a captured process".into(),
            ));
        }
        return Ok(false);
    }
    if modules.is_empty() {
        return Ok(true);
    }
    let array = state
        .heap
        .allocate(engine, modules.len() as u64 * width, true)?
        .ok_or_else(|| EmulatorError::HookError("no room for thread-local data".into()))?;
    for ((_, module), index) in modules.iter().zip(0u32..) {
        let at = copy(engine, state, module)?.unwrap_or_default();
        let slot = array + u64::from(index) * width;
        engine
            .memory
            .write(slot, &at.to_le_bytes()[..width as usize])?;
        write_index(engine, module.index_address, index)?;
    }
    engine
        .memory
        .write_code(pointer, &array.to_le_bytes()[..width as usize])?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::process_trait::VmMemory;
    use remu64::{
        BudgetResource, CowMemory, DEFAULT_PAGE_SIZE, EngineMode, OwnedMemory, Permission,
    };
    use std::sync::Arc;

    #[test]
    fn optional_tls_index_keeps_budget_refusal_but_allows_an_absent_index() {
        let index = DEFAULT_PAGE_SIZE;
        let mut base = OwnedMemory::<DEFAULT_PAGE_SIZE>::new();
        base.map(index, DEFAULT_PAGE_SIZE as usize, Permission::READ)
            .unwrap();
        let memory = CowMemory::new(Arc::new(base) as VmMemory);
        let mut engine = GuestEngine::new_memory(EngineMode::Mode64, memory);
        engine.memory.set_host_byte_limit(Some(0)).unwrap();
        let refused = write_index(&mut engine, index, 7);
        assert!(
            matches!(
                refused,
                Err(EmulatorError::BudgetExhausted {
                    resource: BudgetResource::HostMemory,
                    limit: 0,
                    spent: 0,
                })
            ),
            "{refused:?}"
        );
        assert_eq!(engine.memory.read_u32(index).unwrap(), 0);
        engine
            .memory
            .set_host_byte_limit(Some(4 * DEFAULT_PAGE_SIZE))
            .unwrap();
        write_index(&mut engine, 3 * index, 7).unwrap();
        write_index(&mut engine, index, 7).unwrap();
        assert_eq!(engine.memory.read_u32(index).unwrap(), 7);
    }
}
