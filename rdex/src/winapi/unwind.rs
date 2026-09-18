//! `RtlLookupFunctionEntry`, answered out of the mapped `.pdata` of the
//! module that contains the address.
//!
//! # What it is for
//!
//! x64 exception handling is table-driven: there is no handler chain in the
//! TIB, and a frame is unwound by finding the `RUNTIME_FUNCTION` whose
//! `[BeginAddress, EndAddress)` contains the return address and following its
//! `UNWIND_INFO`. `RtlLookupFunctionEntry` is the find. `__C_specific_handler`
//! calls it, `RtlUnwindEx` calls it, `RtlVirtualUnwind`'s callers call it, and
//! so does every "who called me" trick that walks its own stack — which is why
//! a guest that reaches any of those failed at the import until this shim
//! existed. `rdex::pe_exception` read the table and was compared with the
//! host's unwinder in wave 3; this is the guest-callable half over it.
//!
//! # What it answers, and with what
//!
//! `PRUNTIME_FUNCTION RtlLookupFunctionEntry(DWORD64 ControlPc, PDWORD64 ImageBase, PUNWIND_HISTORY_TABLE HistoryTable)`
//!
//! - The return value is the **guest address of the entry inside the mapped
//!   `.pdata`** — `base + directory RVA + 12 × index` — not a copy of it. A
//!   guest that keeps the pointer, indexes from it, or compares it with
//!   another lookup's result sees what it would see on Windows, whose answer
//!   is a pointer into the same table for the same reason.
//! - `*ImageBase` is written with the module's base **whenever `ControlPc` is
//!   inside a module the environment knows** — before the table is searched,
//!   so on a miss inside a module it is written and the return is still
//!   `NULL`. That is the host's order of operations, measured in
//!   `tests/unwind_host_oracle.rs` on the gap and headers probes (the brief
//!   for this shim said "untouched on a miss"; the host disagreed, and the
//!   host is the reference). For an address in no module at all it is left
//!   alone, also measured, against a stack address.
//! - `HistoryTable` is ignored. It is a caller-side cache of previous answers
//!   that the real function consults before searching and fills after; here
//!   the search is a binary search over a cached table and there is nothing
//!   to speed up. The guest's structure is neither read nor written, which is
//!   within the contract — a `NULL` history table is documented as "none".
//! - **`RUNTIME_FUNCTION_INDIRECT`.** When the entry the search finds has bit
//!   0 of `UnwindInfoAddress` set, that field minus the bit is the RVA of the
//!   `RUNTIME_FUNCTION` the unwinder should use instead, and the real
//!   function returns *that* one. So does this; `tests/unwind_host_oracle.rs`
//!   compares the twelve bytes at the returned address with the host's, so
//!   returning the table entry for an indirect one would be red there.
//! - `NULL` when `ControlPc` is in no module the environment knows
//!   (`*ImageBase` untouched), or is in one but inside no entry (`*ImageBase`
//!   written, as above). The second is what Windows returns for a **leaf
//!   function** — one that neither calls nor adjusts the stack, and so has no
//!   unwind data — and the unwinder treats it as "the return address is at
//!   `[RSP]`". A guest that unwinds through leaf frames depends on this being
//!   `NULL` rather than an error.
//!
//! **Dynamic tables, after the modules.** The host's `RtlLookupFunctionEntry`
//! also consults the *dynamic* function tables a process registers with
//! `RtlAddFunctionTable` / `RtlAddGrowableFunctionTable` /
//! `RtlInstallFunctionTableCallback` (JIT'd code) — but only after its
//! inverted function table has said the address is in no module. A minidump
//! carries those tables in stream 13 (`FunctionTableStream`), and the
//! environment snapshots them at construction into
//! [`WinEnvState::dynamic_function_tables`](super::WinEnvState) through
//! [`ProcessTrait::dynamic_function_tables`](crate::ProcessTrait). For a
//! `ControlPc` in no module, the first table (in the dump's order) whose
//! `min_address..max_address` covers it answers: the entry whose
//! `begin..end` holds `pc - base_address` is returned as its address
//! **inside the process's own registered array** (`function_table` plus
//! twelve times the index, the pointer the host answers with) and
//! `*ImageBase` is written with the table's `base_address`; when no entry
//! holds it the answer is `NULL` and `*ImageBase` is **left alone** — the
//! opposite of the module path's in-module miss, and measured rather than
//! inferred: the first draft wrote the base before searching, as the module
//! path does, and `tests/minidump_streams_host_oracle.rs` was red on the
//! address between two registered entries (2026-09-18). **"The first
//! covering table answers, and a miss inside it is a miss"** is measured
//! too, the same day and in the same oracle: with a second table registered
//! whose range lies inside the first's, the host answers `NULL` for an
//! address in the first table's gap that the second table's entry covers,
//! and answers the *first* table's entry for an address both tables' entries
//! cover — the walk stops at the first table whose range holds the address,
//! and the dump lists the two in that order. The entries are scanned
//! linearly: a table `RtlAddFunctionTable` registered is not required to be
//! sorted (`RF_UNSORTED`), and the host scans those too. The
//! `RUNTIME_FUNCTION_INDIRECT` redirection on this path is inherited from
//! the module path, not measured — no table the oracle registers has an
//! indirect entry. A callback table
//! (`RtlInstallFunctionTableCallback`) has no entries in the dump and no
//! array to point into, so it answers `NULL` where the host would have called
//! the callback; a guest that depends on that is a guest that JITs, and it
//! fails at the missing `RtlInstallFunctionTableCallback` import first.
//! A PE process has no dynamic tables, and for it this paragraph changes
//! nothing: the no-module answer stays `NULL` with `*ImageBase` untouched,
//! which `tests/unwind_host_oracle.rs` pins.
//!
//! One inference rather than measurement remains: a PE32+ module with
//! **no** exception directory at all gets `*ImageBase` written and `NULL`,
//! the same order as an in-module miss — none of the four sample DLLs is such
//! a module, so the oracle has not seen the host do it.
//!
//! # 32-bit guests
//!
//! The export does not exist for them. x86 has no `.pdata` — its frames are
//! unwound through the `FS:[0]` handler chain — and the name is in neither
//! `SysWOW64\ntdll.dll` nor `SysWOW64\kernel32.dll` nor any x86 import
//! library of the SDK (measured 2026-09-18 on this host; the brief for this
//! shim assumed the WOW64 `ntdll` exported it, and it does not). A 32-bit
//! guest can therefore only reach this trampoline through this layer's
//! `GetProcAddress`, which resolves by name and ignores the module, and
//! Windows would have answered that lookup with `NULL`. The shim **fails the
//! run naming the fact** rather than returning a value: returning `NULL` would
//! model a function the 32-bit host does not have, and the trampoline would
//! have to pop some number of bytes for it that no import library decorates.
//! That is also why it is registered [`ShimAbi::X64Only`](super::ShimAbi)
//! rather than with a count.
//!
//! # The cache
//!
//! The table is read out of guest memory once per module and kept in
//! [`WinEnvState::unwind_tables`](super::WinEnvState) keyed by module base,
//! because the callers above call this in a loop — once per frame per unwind —
//! and a `.pdata` of 15,000 entries is 180 KiB to re-read each time. **It is
//! invalidated by nothing.** A module in a dump does not move, and neither
//! does one [`PeProcess`](crate::PeProcess) mapped; the environment's module
//! list is a snapshot taken at install and the table is a function of the
//! bytes at a base in that list. A guest that rewrote its own `.pdata` in
//! place would not be seen — Windows would not see it either, because the
//! loader's inverted function table caches the directory's address and size
//! rather than re-reading the headers, though it does read the entries live.
//!
//! # Failures
//!
//! A module whose headers or table the environment cannot read — a minidump
//! that captured the code but not the `.pdata` pages, say — fails the run
//! naming the module and the range, rather than answering `NULL`. `NULL` here
//! means "leaf function" to the caller, and a guest told that about a frame
//! with a real handler unwinds past it and lands somewhere unrelated to the
//! cause. The distinction between "no table" and "table not here" is
//! [`mapped_exception_directory`]'s, and this shim keeps it.

use std::collections::HashMap;

use remu64::Result;
use remu64::memory::MemoryTrait;

use crate::pe_exception::{
    PeRuntimeFunction, lookup_runtime_function_index, mapped_exception_directory, read_mapped_table,
};
use crate::syscall::CallAbi;

use super::{ApiCall, loader};

/// `RUNTIME_FUNCTION_INDIRECT`, bit 0 of `UnwindInfoAddress`.
const RUNTIME_FUNCTION_INDIRECT: u32 = 1;

/// `sizeof(RUNTIME_FUNCTION)`, the stride the returned address is computed by.
const RUNTIME_FUNCTION_SIZE: u64 = 12;

/// One module's `.pdata`, as cached by base in
/// [`WinEnvState::unwind_tables`](super::WinEnvState).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnwindTable {
    /// RVA of the exception directory — where entry 0 sits in the image.
    pub directory_rva: u32,
    /// The entries, in table order, as
    /// [`read_pe_exception_directory_from_memory`](crate::pe_exception::read_pe_exception_directory_from_memory)
    /// would return them.
    pub entries: Vec<PeRuntimeFunction>,
}

/// The cache: module base to its table. See the module docs for why nothing
/// invalidates it.
pub type UnwindTables = HashMap<u64, UnwindTable>;

/// `PRUNTIME_FUNCTION RtlLookupFunctionEntry(DWORD64 ControlPc, PDWORD64 ImageBase, PUNWIND_HISTORY_TABLE HistoryTable)`.
pub fn rtl_lookup_function_entry(call: &mut ApiCall<'_>) -> Result<u64> {
    if call.abi == CallAbi::Stdcall32 {
        return Err(call.fail(
            "called from a 32-bit guest, but x86 has no .pdata and no 32-bit system DLL exports this name (it is in neither SysWOW64\\ntdll.dll nor SysWOW64\\kernel32.dll); Windows would have answered the GetProcAddress that produced this pointer with NULL",
        ));
    }

    let control_pc = call.arg(0)?;
    let image_base_out = call.arg(1)?;
    // Argument 2, `HistoryTable`, is deliberately not read; see the module docs.

    let Some(base) = loader::module_containing(call, control_pc) else {
        return lookup_dynamic_function_entry(call, control_pc, image_base_out);
    };

    // `ControlPc` is inside the module by `module_containing`'s rule, and a
    // module is under 4 GiB, so the offset fits. If a dump recorded a module
    // whose `size` says otherwise, the address is in no entry a 32-bit RVA can
    // name, which is the `NULL` answer rather than a truncated lookup.
    let Ok(rva) = u32::try_from(control_pc - base) else {
        return Ok(0);
    };

    if !call.state().unwind_tables.contains_key(&base) {
        let table = read_table(call, base).map_err(|error| {
            let module = call
                .state()
                .modules
                .iter()
                .find(|module| module.base_address == base)
                .map_or("<unknown>", |module| module.name.as_str());
            call.fail(format!(
                "the .pdata of `{module}` at {base:#x} cannot be read out of guest memory, so no answer for {control_pc:#x} would be honest (NULL means \"leaf function\" to the caller): {error:#}"
            ))
        })?;
        call.state_mut().unwind_tables.insert(base, table);
    }

    // The module was found, so `*ImageBase` is written **before** the table
    // is searched — measured: the host writes the base for an address inside
    // a module but inside no entry, and then answers `NULL`. A caller that
    // reads `*ImageBase` after a `NULL` to decide "leaf function in *this*
    // module" from "not in any module" depends on it.
    if image_base_out == 0 {
        return Err(call.fail(format!(
            "{control_pc:#x} is in the module at {base:#x} but ImageBase is NULL; the real function would fault writing it"
        )));
    }
    call.engine().memory.write_u64(image_base_out, base)?;

    let table = &call.state().unwind_tables[&base];
    let Some(index) = lookup_runtime_function_index(&table.entries, rva) else {
        return Ok(0);
    };
    let entry = table.entries[index];
    let address = if entry.unwind_info & RUNTIME_FUNCTION_INDIRECT != 0 {
        base + u64::from(entry.unwind_info & !RUNTIME_FUNCTION_INDIRECT)
    } else {
        base + u64::from(table.directory_rva) + index as u64 * RUNTIME_FUNCTION_SIZE
    };
    Ok(address)
}

/// The dynamic-table half of the lookup, for a `ControlPc` the module list
/// does not contain: the first registered table whose range covers it, or
/// `NULL` with `*ImageBase` untouched when none does. See the module docs.
fn lookup_dynamic_function_entry(
    call: &mut ApiCall<'_>,
    control_pc: u64,
    image_base_out: u64,
) -> Result<u64> {
    let Some(table) = call
        .state()
        .dynamic_function_tables
        .iter()
        .find(|table| table.min_address <= control_pc && control_pc < table.max_address)
    else {
        return Ok(0);
    };
    let base = table.base_address;
    let function_table = table.function_table;
    // A table whose range covers the address but whose base is above it (or
    // more than 4 GiB below it) has no entry a 32-bit RVA can name — the
    // `NULL` answer rather than a wrapped one. `RtlAddFunctionTable` computes
    // the range from the entries, so this is not a shape it produces.
    let Some(rva) = control_pc
        .checked_sub(base)
        .and_then(|offset| u32::try_from(offset).ok())
    else {
        return Ok(0);
    };
    // Unlike the module path, `*ImageBase` is written only on a hit:
    // measured, the host leaves it alone for an address inside a dynamic
    // table's range but inside no entry (the first draft wrote it before the
    // search, as the module path does, and the oracle was red on the gap
    // probe).
    let Some((index, entry)) = table
        .entries
        .iter()
        .position(|entry| entry.begin <= rva && rva < entry.end)
        .map(|index| (index, table.entries[index]))
    else {
        return Ok(0);
    };
    if image_base_out == 0 {
        return Err(call.fail(format!(
            "{control_pc:#x} is in the dynamic function table at {base:#x} but ImageBase is NULL; the real function would fault writing it"
        )));
    }
    call.engine().memory.write_u64(image_base_out, base)?;

    // Inherited from the module path, not measured: no table the oracle
    // registers has an indirect entry.
    if entry.unwind_info & RUNTIME_FUNCTION_INDIRECT != 0 {
        let target = u64::from(entry.unwind_info & !RUNTIME_FUNCTION_INDIRECT);
        return base.checked_add(target).ok_or_else(|| {
            call.fail(format!(
                "{control_pc:#x} is entry {index} of the dynamic function table at {base:#x}, whose RUNTIME_FUNCTION_INDIRECT target RVA {target:#x} does not fit above that base"
            ))
        });
    }
    if function_table == 0 {
        return Err(call.fail(format!(
            "{control_pc:#x} is entry {index} of the dynamic function table at {base:#x}, but the dump recorded no address for the table's RUNTIME_FUNCTION array (DYNAMIC_FUNCTION_TABLE::FunctionTable is NULL), so there is no entry address to answer with"
        )));
    }
    // Dump-sourced arithmetic: a crafted `FunctionTable` near the top of the
    // address space is a named failure, not a wrapped pointer.
    function_table
        .checked_add(index as u64 * RUNTIME_FUNCTION_SIZE)
        .ok_or_else(|| {
            call.fail(format!(
                "{control_pc:#x} is entry {index} of the dynamic function table at {base:#x}, but the dump says its RUNTIME_FUNCTION array is at {function_table:#x}, and entry {index} of that array is not an address"
            ))
        })
}

/// One module's table out of guest memory: the directory slot for where
/// entry 0 sits, then the entries the slot names — the two halves of
/// `read_pe_exception_directory_from_memory`, called separately so the
/// headers are walked once and the RVA is kept. A module with no directory
/// gets an empty table and a directory RVA of zero that nothing indexes from.
fn read_table(call: &ApiCall<'_>, base: u64) -> anyhow::Result<UnwindTable> {
    let memory = &call.engine_ref().memory;
    let Some(directory) = mapped_exception_directory(memory, base)? else {
        return Ok(UnwindTable {
            directory_rva: 0,
            entries: Vec::new(),
        });
    };
    let entries = read_mapped_table(memory, base, directory)?;
    Ok(UnwindTable {
        directory_rva: directory.0,
        entries,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The cache's key is the base and its value is per module, which is the
    /// property the two-module oracle case relies on.
    #[test]
    fn the_cache_keys_tables_by_base() {
        let mut tables = UnwindTables::new();
        let one = UnwindTable {
            directory_rva: 0x1000,
            entries: vec![PeRuntimeFunction {
                begin: 0x2000,
                end: 0x2010,
                unwind_info: 0x3000,
            }],
        };
        let two = UnwindTable {
            directory_rva: 0x4000,
            entries: Vec::new(),
        };
        tables.insert(0x1_8000_0000, one.clone());
        tables.insert(0x1_9000_0000, two.clone());
        assert_eq!(tables[&0x1_8000_0000], one);
        assert_eq!(tables[&0x1_9000_0000], two);
    }
}
