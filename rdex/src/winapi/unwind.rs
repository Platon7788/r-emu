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

//!
//! # The unwinder, guest-visible (hardening wave 5, task 2)
//!
//! Wave 5's task 1 built [`virtual_unwind`] and compared it with the host's
//! `RtlVirtualUnwind` frame for frame; the four shims below are how a guest
//! reaches it, each compared with the host's own export in
//! `tests/unwind_host_oracle.rs` — the shim called through its trampoline
//! under the emulator, the host's function called natively, on the same
//! bytes at the same addresses.
//!
//! - **`RtlVirtualUnwind`** resolves the `RUNTIME_FUNCTION` the guest passes
//!   *by pointer* — twelve bytes read out of guest memory, wherever the
//!   guest keeps them — reads the `CONTEXT` it is handed, unwinds, and
//!   writes the registers back into the same record, `*HandlerData` (only
//!   when a handler is returned; the host leaves it alone otherwise),
//!   `*EstablisherFrame` (always), and the `KNONVOLATILE_CONTEXT_POINTERS`
//!   slots when the pointer is not `NULL`: one slot per register the unwind
//!   restored, holding the address it was restored from, the others left as
//!   they were. **What the host writes there was measured** (2026-09-18,
//!   the canonical fixture and a `SAVE_XMM128` one at every byte): the
//!   prologue-replay path writes a slot per `PUSH_NONVOL`, `SAVE_NONVOL` and
//!   `SAVE_XMM128` replayed, and **the epilogue path writes one per emulated
//!   `pop`** — which the documentation does not say and the brief did not
//!   assume. A `FunctionEntry` that does not contain `ControlPc` is refused
//!   by name: the host trusts the caller and replays every code as if the pc
//!   were past the prologue (measured on both sides of the entry — a pc
//!   below `begin` computes a wrapped offset larger than any code's), and
//!   the oracle pins that answer, but an unwinder that answered it would be
//!   answering for a frame nobody described; the refusal names the entry,
//!   the pc and what the host would have done.
//! - **`RtlCaptureContext`** writes the *caller's* context: `Rip` is the
//!   return address at `[rsp]` on entry, `Rsp` the caller's stack pointer
//!   once the call has returned (entry `rsp + 8`), every other register as
//!   it is at entry — the volatiles included, `Rcx` being the record's own
//!   address — and the rest of the record as [`super::context`] lists,
//!   measured against the host's capture on a stub that set every register.
//!   It returns the guest's own `RAX` so the trampoline's write of the
//!   return register changes nothing the host's `VOID` function would have
//!   left alone.
//! - **`RtlRestoreContext`** loads the record into the engine and the run
//!   continues there; it does not return to its caller, and
//!   [`ApiCall::resume_at`] is how the trampoline learns not to perform a
//!   `ret`. An `ExceptionRecord` is accepted and ignored unless its flags
//!   carry `EXCEPTION_UNWINDING` and its code is `STATUS_LONGJUMP` or
//!   `STATUS_UNWIND_CONSOLIDATE`, the two the host acts on (a `longjmp`
//!   buffer to restore, a consolidation callback to call — the second is
//!   task 3's, the first has no caller yet); those are refused by name.
//! - **`RtlUnwindEx`**, for frames without an unwind handler: the current
//!   frame is the caller's (as `RtlCaptureContext` would capture it), and
//!   each frame is looked up with the same table cache
//!   [`rtl_lookup_function_entry`] keeps, unwound with `UNW_FLAG_UHANDLER`,
//!   and left behind until the one whose `EstablisherFrame` is `TargetFrame`
//!   — whose own context, not its caller's, is what continues, with `Rip =
//!   TargetIp` and `Rax = ReturnValue`, as the host does. A frame in no
//!   table is a leaf: `[Rsp]` is its return address and `Rsp` its frame. A
//!   frame whose info carries an unwind handler **fails the run by name**
//!   until task 3 dispatches it. Refused by name too: a `NULL` `TargetFrame`
//!   (an exit unwind), a walk that passes the target without meeting it, one
//!   that runs off the stack, and one that walks [`MAX_UNWIND_FRAMES`]
//!   frames without arriving — each naming the frame count and the pc. The
//!   `ContextRecord` is written as the host writes it (it is the host's
//!   working record): the current frame's capture first, and at the end
//!   **the context one unwind past the target** — the target's caller, with
//!   `Rax = ReturnValue` and `Rip` the target's return address — not the
//!   context that continues; measured 2026-09-18 on the three-frame stub,
//!   where the brief had the record restored as-is. `HistoryTable` is
//!   ignored as the lookup ignores it. The "passed the target" refusal is
//!   inferred, not measured: the host raises a status there, which the
//!   oracle cannot catch natively.
//!
//! The 32-bit rule differs per name and is what the SDK's x86 import
//! libraries say (see the registration in [`super`]): `RtlVirtualUnwind`
//! and `RtlUnwindEx` are 64-bit only and refused as
//! [`rtl_lookup_function_entry`] refuses; `RtlCaptureContext` and
//! `RtlRestoreContext` exist on x86 with a different record, and are refused
//! by name because that record is not modelled.

use std::collections::HashMap;

use remu64::Result;
use remu64::memory::MemoryTrait;

use crate::pe_exception::{
    PeRuntimeFunction, lookup_runtime_function_index, mapped_exception_directory, read_mapped_table,
};
use crate::syscall::{CallAbi, GuestEngine};
use crate::thread_context::{GPR_ENCODING_ORDER, ThreadContext, XMM_REGISTERS};
use crate::unwind::{HandlerType, Unwound, virtual_unwind};

use super::context::{self, CONTEXT_FULL, GuestContext};
use super::{ApiCall, loader};

/// `RUNTIME_FUNCTION_INDIRECT`, bit 0 of `UnwindInfoAddress`.
const RUNTIME_FUNCTION_INDIRECT: u32 = 1;

/// `sizeof(RUNTIME_FUNCTION)`, the stride the returned address is computed by.
const RUNTIME_FUNCTION_SIZE: u64 = 12;

/// How many frames `RtlUnwindEx` walks before calling the walk a loop. The
/// deepest chain the oracle's stubs build is three; a guest unwinding
/// through sixty-four frames without meeting its target is a guest whose
/// target frame is not on the stack.
pub const MAX_UNWIND_FRAMES: usize = 64;

/// `EXCEPTION_UNWINDING`, the `ExceptionFlags` bit a record carries while an
/// unwind is in progress.
const EXCEPTION_UNWINDING: u32 = 0x2;
/// `STATUS_LONGJUMP`: an `ExceptionRecord` `RtlRestoreContext` acts on by
/// restoring the jump buffer it carries.
const STATUS_LONGJUMP: u32 = 0x8000_0026;
/// `STATUS_UNWIND_CONSOLIDATE`: an `ExceptionRecord` `RtlRestoreContext`
/// acts on by calling the consolidation callback it carries.
const STATUS_UNWIND_CONSOLIDATE: u32 = 0x8000_0029;

/// `EXCEPTION_RECORD.ExceptionFlags`.
const EXCEPTION_RECORD_FLAGS: u64 = 4;

/// `KNONVOLATILE_CONTEXT_POINTERS.IntegerContext[0]`: the sixteen
/// `FloatingContext` pointers come first, eight bytes each.
const CONTEXT_POINTERS_INTEGER: u64 = 16 * 8;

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

/// What a lookup found for a `ControlPc`: the base `*ImageBase` is to be
/// written with, when the host would write it, and the entry — its guest
/// address and its twelve bytes — when there is one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Found {
    /// `Some` exactly when the host writes `*ImageBase`: inside a module
    /// whether or not an entry was found, and on a dynamic-table hit.
    image_base: Option<u64>,
    /// The entry, as `(address, entry)`.
    entry: Option<(u64, PeRuntimeFunction)>,
}

/// `PRUNTIME_FUNCTION RtlLookupFunctionEntry(DWORD64 ControlPc, PDWORD64 ImageBase, PUNWIND_HISTORY_TABLE HistoryTable)`.
pub fn rtl_lookup_function_entry(call: &mut ApiCall<'_>) -> Result<u64> {
    refuse_32_bit_for_missing_export(call)?;

    let control_pc = call.arg(0)?;
    let image_base_out = call.arg(1)?;
    // Argument 2, `HistoryTable`, is deliberately not read; see the module docs.

    let found = find_function_entry(call, control_pc)?;
    if let Some(base) = found.image_base {
        if image_base_out == 0 {
            return Err(call.fail(format!(
                "{control_pc:#x} is in the module or dynamic function table at {base:#x} but ImageBase is NULL; the real function would fault writing it"
            )));
        }
        call.engine().memory.write_u64(image_base_out, base)?;
    }
    Ok(found.entry.map_or(0, |(address, _)| address))
}

/// The refusal every 64-bit-only row makes of a 32-bit caller: x86 has no
/// `.pdata`, and no 32-bit system DLL exports the name (module docs).
fn refuse_32_bit_for_missing_export(call: &ApiCall<'_>) -> Result<()> {
    if call.abi == CallAbi::Stdcall32 {
        return Err(call.fail(
            "called from a 32-bit guest, but x86 has no .pdata and no 32-bit system DLL exports this name (it is in neither SysWOW64\\ntdll.dll nor SysWOW64\\kernel32.dll); Windows would have answered the GetProcAddress that produced this pointer with NULL",
        ));
    }
    Ok(())
}

/// The refusal the two names that *do* exist on x86 make: the 32-bit callee
/// takes a `CONTEXT` of a different shape (716 bytes, `Eip` at `0xb8`), and
/// modelling it is not this layer's yet.
fn refuse_32_bit_for_unmodelled_record(call: &ApiCall<'_>) -> Result<()> {
    if call.abi == CallAbi::Stdcall32 {
        return Err(call.fail(
            "called from a 32-bit guest: the x86 export exists (the SDK's x86 import libraries carry it, and the registration's convention is the x86 callee's), but its record is the 32-bit CONTEXT, which this layer does not model; a 32-bit guest's frames are unwound through the FS:[0] handler chain and no shim here follows it",
        ));
    }
    Ok(())
}

/// The lookup behind [`rtl_lookup_function_entry`] and the walk of
/// [`rtl_unwind_ex`]: the module path, with its table cached per base, then
/// the dynamic tables. The `*ImageBase` rules of both paths — written on any
/// in-module probe, on a dynamic-table hit only — are carried in
/// [`Found::image_base`] so the shim writes what the host writes and the
/// walk ignores it.
fn find_function_entry(call: &mut ApiCall<'_>, control_pc: u64) -> Result<Found> {
    let Some(base) = loader::module_containing(call, control_pc) else {
        return find_dynamic_function_entry(call, control_pc);
    };

    // `ControlPc` is inside the module by `module_containing`'s rule, and a
    // module is under 4 GiB, so the offset fits. If a dump recorded a module
    // whose `size` says otherwise, the address is in no entry a 32-bit RVA can
    // name, which is the `NULL` answer rather than a truncated lookup.
    let Ok(rva) = u32::try_from(control_pc - base) else {
        return Ok(Found {
            image_base: Some(base),
            entry: None,
        });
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
    let table = &call.state().unwind_tables[&base];
    let Some(index) = lookup_runtime_function_index(&table.entries, rva) else {
        return Ok(Found {
            image_base: Some(base),
            entry: None,
        });
    };
    let entry = table.entries[index];
    let address = if entry.unwind_info & RUNTIME_FUNCTION_INDIRECT != 0 {
        base + u64::from(entry.unwind_info & !RUNTIME_FUNCTION_INDIRECT)
    } else {
        base + u64::from(table.directory_rva) + index as u64 * RUNTIME_FUNCTION_SIZE
    };
    let entry = read_runtime_function(call, address)?;
    Ok(Found {
        image_base: Some(base),
        entry: Some((address, entry)),
    })
}

/// The dynamic-table half of the lookup, for a `ControlPc` the module list
/// does not contain: the first registered table whose range covers it, or
/// `NULL` with `*ImageBase` untouched when none does. See the module docs.
fn find_dynamic_function_entry(call: &mut ApiCall<'_>, control_pc: u64) -> Result<Found> {
    const NOTHING: Found = Found {
        image_base: None,
        entry: None,
    };
    let Some(table) = call
        .state()
        .dynamic_function_tables
        .iter()
        .find(|table| table.min_address <= control_pc && control_pc < table.max_address)
    else {
        return Ok(NOTHING);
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
        return Ok(NOTHING);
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
        return Ok(NOTHING);
    };

    // Inherited from the module path, not measured: no table the oracle
    // registers has an indirect entry.
    let address = if entry.unwind_info & RUNTIME_FUNCTION_INDIRECT != 0 {
        let target = u64::from(entry.unwind_info & !RUNTIME_FUNCTION_INDIRECT);
        base.checked_add(target).ok_or_else(|| {
            call.fail(format!(
                "{control_pc:#x} is entry {index} of the dynamic function table at {base:#x}, whose RUNTIME_FUNCTION_INDIRECT target RVA {target:#x} does not fit above that base"
            ))
        })?
    } else {
        if function_table == 0 {
            return Err(call.fail(format!(
                "{control_pc:#x} is entry {index} of the dynamic function table at {base:#x}, but the dump recorded no address for the table's RUNTIME_FUNCTION array (DYNAMIC_FUNCTION_TABLE::FunctionTable is NULL), so there is no entry address to answer with"
            )));
        }
        // Dump-sourced arithmetic: a crafted `FunctionTable` near the top of
        // the address space is a named failure, not a wrapped pointer.
        function_table
            .checked_add(index as u64 * RUNTIME_FUNCTION_SIZE)
            .ok_or_else(|| {
                call.fail(format!(
                    "{control_pc:#x} is entry {index} of the dynamic function table at {base:#x}, but the dump says its RUNTIME_FUNCTION array is at {function_table:#x}, and entry {index} of that array is not an address"
                ))
            })?
    };
    // The entry the *address* names, as the host answers with a pointer into
    // the process's own array: for an unredirected entry it is the one the
    // stream carried, for an indirect one the twelve bytes at the target.
    let entry = if entry.unwind_info & RUNTIME_FUNCTION_INDIRECT != 0 {
        read_runtime_function(call, address)?
    } else {
        entry
    };
    Ok(Found {
        image_base: Some(base),
        entry: Some((address, entry)),
    })
}

/// The twelve bytes of a `RUNTIME_FUNCTION` at a guest address.
fn read_runtime_function(call: &ApiCall<'_>, address: u64) -> Result<PeRuntimeFunction> {
    let mut bytes = [0u8; 12];
    call.engine_ref().memory.read(address, &mut bytes)?;
    let field =
        |at: usize| u32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]]);
    Ok(PeRuntimeFunction {
        begin: field(0),
        end: field(4),
        unwind_info: field(8),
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

// ===========================================================================
// RtlVirtualUnwind
// ===========================================================================

/// `PEXCEPTION_ROUTINE RtlVirtualUnwind(DWORD HandlerType, DWORD64 ImageBase, DWORD64 ControlPc, PRUNTIME_FUNCTION FunctionEntry, PCONTEXT ContextRecord, PVOID *HandlerData, PDWORD64 EstablisherFrame, PKNONVOLATILE_CONTEXT_POINTERS ContextPointers)`.
pub fn rtl_virtual_unwind(call: &mut ApiCall<'_>) -> Result<u64> {
    refuse_32_bit_for_missing_export(call)?;

    let handler_type = call.arg_u32(0)?;
    let image_base = call.arg(1)?;
    let control_pc = call.arg(2)?;
    let function_entry = call.arg(3)?;
    let context_record = call.arg(4)?;
    let handler_data_out = call.arg(5)?;
    let establisher_frame_out = call.arg(6)?;
    let context_pointers = call.arg(7)?;

    let handler_type = match handler_type {
        0 => HandlerType::None,
        1 => HandlerType::Exception,
        2 => HandlerType::Unwind,
        other => {
            return Err(call.fail(format!(
                "HandlerType {other:#x} is none of UNW_FLAG_NHANDLER (0), UNW_FLAG_EHANDLER (1) or UNW_FLAG_UHANDLER (2); the host tests the value as a mask against UNWIND_INFO.Flags, and what it answers for a combination has not been measured"
            )));
        }
    };
    for (pointer, what) in [
        (function_entry, "FunctionEntry"),
        (context_record, "ContextRecord"),
        (handler_data_out, "HandlerData"),
        (establisher_frame_out, "EstablisherFrame"),
    ] {
        if pointer == 0 {
            return Err(call.fail(format!(
                "{what} is NULL for ControlPc {control_pc:#x}; the real function would fault on it"
            )));
        }
    }

    let entry = read_runtime_function(call, function_entry)?;
    if entry.unwind_info & RUNTIME_FUNCTION_INDIRECT != 0 {
        return Err(call.fail(format!(
            "the RUNTIME_FUNCTION at {function_entry:#x} ({entry:?}) carries RUNTIME_FUNCTION_INDIRECT; RtlLookupFunctionEntry resolves those before an unwinder sees them, and the host's answer for an unresolved one has not been measured"
        )));
    }
    let function_start = image_base.checked_add(u64::from(entry.begin));
    let function_end = image_base.checked_add(u64::from(entry.end));
    match (function_start, function_end) {
        (Some(start), Some(end)) if start <= control_pc && control_pc < end => {}
        _ => {
            return Err(call.fail(format!(
                "ControlPc {control_pc:#x} is not inside the RUNTIME_FUNCTION at {function_entry:#x} ({entry:?}, [{:#x}, {:#x}) of the image at {image_base:#x}); the host trusts the caller here and would replay every unwind code as if the pc were past the prologue (measured 2026-09-18 with the pc below `begin` and past `end`), which is an answer for a frame nobody described — the entry to unwind with is the one RtlLookupFunctionEntry returns for the pc",
                function_start.unwrap_or(u64::MAX),
                function_end.unwrap_or(u64::MAX)
            )));
        }
    }

    let context = context::read(&call.engine_ref().memory, context_record)?;
    let unwound = virtual_unwind(
        &call.engine_ref().memory,
        image_base,
        control_pc,
        &entry,
        &context.registers,
        handler_type,
    )
    .map_err(|error| {
        call.fail(format!(
            "unwinding ControlPc {control_pc:#x} through the RUNTIME_FUNCTION at {function_entry:#x} ({entry:?}): {error:#}"
        ))
    })?;

    let memory = &mut call.engine().memory;
    context::write_registers(memory, context_record, &unwound.context)?;
    memory.write_u64(establisher_frame_out, unwound.establisher_frame)?;
    // `*HandlerData` is written only beside a handler — the host leaves it
    // alone otherwise (task 1's oracle observes the sentinel surviving).
    if let Some(language_data) = unwound.language_data {
        memory.write_u64(handler_data_out, language_data)?;
    }
    if context_pointers != 0 {
        write_context_pointers(memory, context_pointers, &unwound)?;
    }
    Ok(unwound.handler.unwrap_or(0))
}

/// Fill the `KNONVOLATILE_CONTEXT_POINTERS` at `address` for the registers
/// the unwind restored — `FloatingContext[16]` first, then
/// `IntegerContext[16]` — and leave the other slots as they are, which is
/// what the host does (measured; see [`crate::unwind::ContextPointers`]).
fn write_context_pointers(
    memory: &mut dyn MemoryTrait,
    address: u64,
    unwound: &Unwound,
) -> Result<()> {
    let slot = |offset: u64| -> Result<u64> {
        address.checked_add(offset).ok_or_else(|| {
            remu64::EmulatorError::HookError(format!(
                "the KNONVOLATILE_CONTEXT_POINTERS at {address:#x} runs past the end of the address space at offset {offset:#x}"
            ))
        })
    };
    for (index, restored) in unwound.restored_from.xmm.iter().enumerate() {
        if let Some(from) = restored {
            memory.write_u64(slot(index as u64 * 8)?, *from)?;
        }
    }
    for (index, restored) in unwound.restored_from.integer.iter().enumerate() {
        if let Some(from) = restored {
            memory.write_u64(slot(CONTEXT_POINTERS_INTEGER + index as u64 * 8)?, *from)?;
        }
    }
    Ok(())
}

// ===========================================================================
// RtlCaptureContext / RtlRestoreContext
// ===========================================================================

/// The caller's `Rip` and `Rsp` at a trampoline: the return address at
/// `[entry_rsp]`, and the stack pointer once the call has returned.
fn caller_rip_and_rsp(call: &ApiCall<'_>) -> Result<(u64, u64)> {
    let entry_rsp = call.entry_rsp;
    let rip = call.engine_ref().memory.read_u64(entry_rsp)?;
    let rsp = entry_rsp.checked_add(8).ok_or_else(|| {
        call.fail(format!(
            "the caller's stack pointer above {entry_rsp:#x} is not an address"
        ))
    })?;
    Ok((rip, rsp))
}

/// `VOID RtlCaptureContext(PCONTEXT ContextRecord)`.
pub fn rtl_capture_context(call: &mut ApiCall<'_>) -> Result<u64> {
    refuse_32_bit_for_unmodelled_record(call)?;
    let context_record = call.arg(0)?;
    if context_record == 0 {
        return Err(
            call.fail("ContextRecord is NULL; the real function would fault writing the record")
        );
    }
    let (rip, rsp) = caller_rip_and_rsp(call)?;
    let engine = call.engine();
    context::write_captured(engine, context_record, rip, rsp)?;
    // `VOID`: the trampoline writes the return register, so hand it what the
    // register already holds.
    engine.try_reg_read(remu64::Register::RAX)
}

/// `VOID RtlRestoreContext(PCONTEXT ContextRecord, PEXCEPTION_RECORD ExceptionRecord)`.
pub fn rtl_restore_context(call: &mut ApiCall<'_>) -> Result<u64> {
    refuse_32_bit_for_unmodelled_record(call)?;
    let context_record = call.arg(0)?;
    let exception_record = call.arg(1)?;
    if context_record == 0 {
        return Err(
            call.fail("ContextRecord is NULL; the real function would fault reading the record")
        );
    }
    refuse_actionable_exception_record(call, exception_record, true)?;
    let context = context::read(&call.engine_ref().memory, context_record)?;
    resume(call, &context)
}

/// Load `context` and continue there. A record whose flags select none of
/// the control, integer and floating-point sets would leave the run at the
/// trampoline — the next instruction there is the next slot's `INT3` — so
/// it is refused by name rather than resumed into.
fn resume(call: &mut ApiCall<'_>, context: &GuestContext) -> Result<u64> {
    let selected = context.flags
        & (context::CONTEXT_CONTROL | context::CONTEXT_INTEGER | context::CONTEXT_FLOATING_POINT)
        & !context::CONTEXT_AMD64;
    if selected == 0 {
        return Err(call.fail(format!(
            "the CONTEXT's ContextFlags {:#x} select neither CONTEXT_CONTROL, CONTEXT_INTEGER nor CONTEXT_FLOATING_POINT, so nothing would be loaded and the run would continue at the trampoline; the host loads what the flags say",
            context.flags
        )));
    }
    call.resume_at(context)?;
    Ok(0)
}

/// The `ExceptionRecord` rule shared by the restore and the unwind: `NULL`
/// is the common case and needs nothing; a record whose code is
/// `STATUS_LONGJUMP` or `STATUS_UNWIND_CONSOLIDATE` — with the
/// `EXCEPTION_UNWINDING` flag, when `check_flag` — is one the host acts on
/// beyond loading the context, and is refused by name; any other record is
/// accepted and ignored, as the host ignores it there.
fn refuse_actionable_exception_record(
    call: &ApiCall<'_>,
    exception_record: u64,
    check_flag: bool,
) -> Result<()> {
    if exception_record == 0 {
        return Ok(());
    }
    let memory = &call.engine_ref().memory;
    let code = memory.read_u32(exception_record)?;
    let flags_at = exception_record
        .checked_add(EXCEPTION_RECORD_FLAGS)
        .ok_or_else(|| {
            call.fail(format!(
                "the EXCEPTION_RECORD at {exception_record:#x} runs past the end of the address space"
            ))
        })?;
    let flags = memory.read_u32(flags_at)?;
    let unwinding = !check_flag || flags & EXCEPTION_UNWINDING != 0;
    match code {
        STATUS_LONGJUMP if unwinding => Err(call.fail(format!(
            "the EXCEPTION_RECORD at {exception_record:#x} carries STATUS_LONGJUMP (flags {flags:#x}): the host restores the jump buffer the record names rather than the CONTEXT, which no caller here has needed yet"
        ))),
        STATUS_UNWIND_CONSOLIDATE if unwinding => Err(call.fail(format!(
            "the EXCEPTION_RECORD at {exception_record:#x} carries STATUS_UNWIND_CONSOLIDATE (flags {flags:#x}): the host calls the consolidation callback the record names, which is a guest call; not yet dispatched (wave 5 task 3)"
        ))),
        _ => Ok(()),
    }
}

// ===========================================================================
// RtlUnwindEx, for frames without an unwind handler
// ===========================================================================

/// The context at a trampoline as `RtlCaptureContext` would capture it:
/// every register as the engine holds it, `Rip` and `Rsp` the caller's.
fn current_context(engine: &GuestEngine, rip: u64, rsp: u64) -> Result<ThreadContext> {
    let mut context = ThreadContext::new_x64(0, 0);
    for (slot, reg) in context.gpr.iter_mut().zip(GPR_ENCODING_ORDER) {
        *slot = engine.try_reg_read(reg)?;
    }
    context.gpr[4] = rsp;
    context.rip = rip;
    context.rflags = engine.cpu.rflags.bits();
    context.mxcsr = engine.cpu.mxcsr;
    for (slot, reg) in context.xmm.iter_mut().zip(XMM_REGISTERS) {
        *slot = engine.try_xmm_read(reg)?;
    }
    Ok(context)
}

/// `VOID RtlUnwindEx(PVOID TargetFrame, PVOID TargetIp, PEXCEPTION_RECORD ExceptionRecord, PVOID ReturnValue, PCONTEXT ContextRecord, PUNWIND_HISTORY_TABLE HistoryTable)`.
pub fn rtl_unwind_ex(call: &mut ApiCall<'_>) -> Result<u64> {
    refuse_32_bit_for_missing_export(call)?;

    let target_frame = call.arg(0)?;
    let target_ip = call.arg(1)?;
    let exception_record = call.arg(2)?;
    let return_value = call.arg(3)?;
    let context_record = call.arg(4)?;
    // Argument 5, `HistoryTable`, is a caller-side cache the lookup does not
    // consult; see the module docs.

    if target_frame == 0 {
        return Err(call.fail(
            "TargetFrame is NULL, which asks for an exit unwind — every frame on the stack unwound and the thread's handlers run with EXCEPTION_EXIT_UNWIND; only frames with no handler are unwound here, and a walk to the top of the stack has no frame to continue in",
        ));
    }
    if context_record == 0 {
        return Err(call.fail(
            "ContextRecord is NULL; the real function captures the current context into it and would fault",
        ));
    }
    refuse_actionable_exception_record(call, exception_record, false)?;

    let (rip, rsp) = caller_rip_and_rsp(call)?;
    let mut context = current_context(call.engine_ref(), rip, rsp)?;
    // The record is the host's working copy: the current frame's capture
    // first, then what the walk leaves in it (below).
    context::write_captured(call.engine(), context_record, rip, rsp)?;

    let mut frames = 0usize;
    loop {
        let pc = context.rip;
        if frames == MAX_UNWIND_FRAMES {
            return Err(call.fail(format!(
                "walked {MAX_UNWIND_FRAMES} frames from {rip:#x} without reaching TargetFrame {target_frame:#x}; frame {frames} is at pc {pc:#x}, rsp {:#x} — the target is not on this stack",
                context.rsp()
            )));
        }
        let found = find_function_entry(call, pc)?;
        // This frame's establisher, and its caller's context.
        let (establisher_frame, caller) = match found.entry {
            Some((address, entry)) => {
                let base = found.image_base.unwrap_or(0);
                let unwound = virtual_unwind(
                    &call.engine_ref().memory,
                    base,
                    pc,
                    &entry,
                    &context,
                    HandlerType::Unwind,
                )
                .map_err(|error| {
                    call.fail(format!(
                        "frame {frames} at pc {pc:#x} (RUNTIME_FUNCTION at {address:#x}, {entry:?}, rsp {:#x}) could not be unwound: {error:#}",
                        context.rsp()
                    ))
                })?;
                if let Some(handler) = unwound.handler {
                    return Err(call.fail(format!(
                        "frame {frames} at pc {pc:#x} (establisher {:#x}) has an unwind handler at {handler:#x}; not yet dispatched (wave 5 task 3)",
                        unwound.establisher_frame
                    )));
                }
                (unwound.establisher_frame, unwound.context)
            }
            None => {
                // A leaf: no entry, so the return address is at `[Rsp]` and
                // the frame is `Rsp` itself (inferred from the unwinder's
                // rule for a codeless entry at its `begin`, not measured —
                // the oracle's stacks have no leaf frame between the caller
                // and the target).
                let leaf_rsp = context.rsp();
                let return_address = call
                    .engine_ref()
                    .memory
                    .read_u64(leaf_rsp)
                    .map_err(|error| {
                        call.fail(format!(
                            "frame {frames} at pc {pc:#x} is in no function table (a leaf), and its return address at [rsp] = {leaf_rsp:#x} cannot be read — the walk ran off the stack without reaching TargetFrame {target_frame:#x}: {error}"
                        ))
                    })?;
                let mut caller = context.clone();
                caller.rip = return_address;
                caller.gpr[4] = leaf_rsp.checked_add(8).ok_or_else(|| {
                    call.fail(format!(
                        "frame {frames}: popping the leaf's return address from {leaf_rsp:#x} wraps the stack pointer"
                    ))
                })?;
                (leaf_rsp, caller)
            }
        };
        if establisher_frame == target_frame {
            // The target frame's own context continues — not its caller's —
            // but what the host leaves in `ContextRecord` is the caller's,
            // with `Rax = ReturnValue` and `Rip` the target's return address
            // rather than `TargetIp` (measured 2026-09-18 on the three-frame
            // stub: the record held the frame above the target, `Rsp` at
            // `target + 0x70`, its pushed registers restored, and `Rax`
            // replaced; the brief had the record restored as-is). The
            // record's contents are unobservable to a guest that lands
            // where it asked to — nothing returns from here — so this is
            // fidelity for the oracle's sake, written once.
            let mut leftover = caller;
            leftover.gpr[0] = return_value;
            context::write_registers(&mut call.engine().memory, context_record, &leftover)?;
            break;
        }
        if establisher_frame > target_frame {
            return Err(call.fail(format!(
                "frame {frames} at pc {pc:#x} has establisher frame {establisher_frame:#x}, above TargetFrame {target_frame:#x}: the walk passed the target without meeting it (the host raises STATUS_INVALID_UNWIND_TARGET here — inferred, not measured)"
            )));
        }
        context = caller;
        frames += 1;
    }

    context.rip = target_ip;
    context.gpr[0] = return_value;
    resume(
        call,
        &GuestContext {
            flags: CONTEXT_FULL,
            registers: context,
        },
    )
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
