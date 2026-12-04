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
        if engine
            .memory
            .read(module.raw_data_start + offset, part)
            .is_err()
        {
            return Ok(None);
        }
        engine.memory.write(at + offset, part)?;
    }
    Ok(Some(at))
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
        let written = engine
            .memory
            .write_code(module.index_address, &index.to_le_bytes());
        // A directory may name no place for it, and then nothing reads it.
        _ = written;
    }
    engine
        .memory
        .write_code(pointer, &array.to_le_bytes()[..width as usize])?;
    Ok(true)
}
