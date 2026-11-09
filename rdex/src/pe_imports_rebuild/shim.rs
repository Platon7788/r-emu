//! Captured declarations and loader evidence for a known IAT range.
//!
//! An IAT alone cannot say what a shimmed slot was bound for. This door
//! keeps the descriptor/INT relation before an analysis overlay erases it;
//! the ordinary rebuild and candidate scan remain export-address readers.

use super::*;
use crate::pe_imports::read_pe_imports_from_memory_typed;
use crate::peb::{LDR_FLAG_SHIM_DLL, LdrEntry, LdrList, ldr_pointer, walk_ldr_list};
use crate::process_trait::ProcessArchitecture;

/// A slot bound for an import in [`RebuiltImports::imports`] but whose
/// captured value lands in a loader-reported shim module, not the bound
/// import's ordinary implementation. The import with this `iat_rva` keeps
/// its captured library and name/ordinal; this record names the redirect.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct ShimRedirect {
    /// The slot's RVA, joining this record to its preserved `PeImport`.
    pub iat_rva: u32,
    /// The non-zero value captured in that slot.
    pub value: u64,
    /// The shim module's loader-recorded bare name.
    pub shim_module: String,
    /// The shim's captured `DllBase`.
    pub shim_base: u64,
    /// The shim's captured `SizeOfImage`, also required of the module set.
    pub shim_size: u64,
    /// The address of the captured `LDR_DATA_TABLE_ENTRY`.
    pub ldr_entry: u64,
    /// The captured `Flags`, including [`LDR_FLAG_SHIM_DLL`].
    pub ldr_flags: u32,
}

/// Slot declarations and loader entries captured from one memory view.
///
/// Construct with [`capture`](Self::capture) while the dump still holds the
/// descriptors and their `OriginalFirstThunk` tables, then pass it to
/// [`rebuild_imports_from_memory_with_context_typed`] for a known IAT range.
/// Private fields prevent a disk-import vector or a list of module names
/// from standing in for that captured evidence. A context belongs to one
/// importer base, width and image size; it must not be reused for another
/// process or capture even if its addresses happen to coincide.
///
/// An incoming dump whose descriptors/INT are already absent cannot name
/// the original binding of an unexported shim address. Such a slot remains
/// unresolved, never guessed from an unlocated name table or a disk twin.
#[derive(Debug, Clone)]
pub struct ImportRebuildContext {
    base: u64,
    width: ThunkWidth,
    size_of_image: u32,
    declarations: BTreeMap<u32, (PeImport, u64)>,
    shims: BTreeMap<u64, LdrEntry>,
}

impl ImportRebuildContext {
    /// Read the importer's declarations and the same memory's loader list.
    ///
    /// `peb` and `architecture` select that dump's loader world. Only a
    /// captured descriptor/INT contributes a declaration: no import
    /// directory or no `OriginalFirstThunk` contributes none for those
    /// slots, as the import reader specifies. A malformed/unreadable table
    /// or loader list is refused, never treated as an empty list. Loader
    /// entries with duplicate bases are refused rather than choosing flags.
    pub fn capture(
        memory: &dyn MemoryTrait,
        base: u64,
        peb: u64,
        architecture: ProcessArchitecture,
    ) -> RebuildResult<Self> {
        let module = module_at(memory, base)?;
        let width = ThunkWidth::of_source(&module);
        if !matches!(
            (architecture, width),
            (ProcessArchitecture::X86, ThunkWidth::Bits32)
                | (ProcessArchitecture::X64, ThunkWidth::Bits64)
        ) {
            return Err(PeImportsRebuildError::ShimEvidence {
                base,
                reason: "the importer width and the selected loader world differ".to_string(),
            });
        }
        let imports = read_pe_imports_from_memory_typed(memory, base)
            .map_err(PeImportsRebuildError::ImportDirectory)?;
        let mut declarations = BTreeMap::new();
        for import in imports {
            let iat_rva = import.iat_rva;
            let value = read_slot(&module, iat_rva, width, &|| {
                "the captured import address table slot".to_string()
            })?;
            if declarations.insert(iat_rva, (import, value)).is_some() {
                return Err(PeImportsRebuildError::SlotOwnedTwice { iat_rva });
            }
        }
        let entries = (|| -> anyhow::Result<Vec<LdrEntry>> {
            let ldr = ldr_pointer(memory, peb, architecture)?;
            walk_ldr_list(memory, ldr, architecture, LdrList::InLoadOrder)
        })()
        .map_err(|error| PeImportsRebuildError::ShimEvidence {
            base,
            reason: format!("the captured loader list could not be read: {error:#}"),
        })?;
        let mut seen = BTreeSet::new();
        let mut shims = BTreeMap::new();
        for entry in entries {
            if !seen.insert(entry.base) {
                return Err(PeImportsRebuildError::ShimEvidence {
                    base,
                    reason: format!("two loader entries claim module base {:#x}", entry.base),
                });
            }
            if entry.flags & LDR_FLAG_SHIM_DLL != 0 {
                checked_va(entry.base, entry.size, "the captured shim module's extent")?;
                shims.insert(entry.base, entry);
            }
        }
        Ok(Self {
            base,
            width,
            size_of_image: module.size_of_image(),
            declarations,
            shims,
        })
    }
}

/// Rebuild a known IAT range with declarations and shim-loader evidence
/// previously captured from the same dump.
///
/// A slot is a typed shim redirect only when its exact RVA has a captured
/// declaration and its current value lies in both the supplied module's
/// range and a captured `ShimDll` loader entry with the same base and size.
/// The original `PeImport` is kept in `imports`, and `shim_redirects` names
/// the owning shim and its captured flags. No module name, slot or RVA is
/// special. Other slots use the ordinary export-address rule unchanged;
/// missing binding/flags/extent agreement never excuses an unresolved slot.
///
/// This door does not make the export-only [`find_iat_candidates`] accept
/// arbitrary interior addresses of shim modules. The caller supplies the
/// known IAT range. It also cannot restore binding evidence an incoming
/// dump had already lost; see [`ImportRebuildContext`].
pub fn rebuild_imports_from_memory_with_context_typed(
    memory: &dyn MemoryTrait,
    base: u64,
    iat: (u32, u32),
    modules: &[ModuleInfo],
    exports_of: &ExportsOf<'_>,
    context: &ImportRebuildContext,
) -> RebuildResult<RebuiltImports> {
    let module = module_at(memory, base)?;
    if base != context.base
        || ThunkWidth::of_source(&module) != context.width
        || module.size_of_image() != context.size_of_image
    {
        return Err(PeImportsRebuildError::ShimEvidence {
            base,
            reason: "the binding context belongs to a different importer base, width or image size"
                .to_string(),
        });
    }
    let checkpoint = Checkpoint::never();
    let slots = read_iat_slots(&module, iat, &checkpoint)?;
    let table = ModuleTable::new(modules);
    let mut ordinary = Vec::new();
    let mut redirects = Vec::new();
    let mut redirect_bytes = 0u64;
    for (iat_rva, value) in slots {
        let found = context
            .declarations
            .get(&iat_rva)
            .and_then(|(import, captured)| {
                if value != *captured {
                    return None;
                }
                let owner = table.get(table.index_of(value)?);
                let entry = context.shims.get(&owner.base_address)?;
                if owner.size != entry.size || entry.size == 0 {
                    return None;
                }
                let name = shim_name(entry)?;
                Some((import, entry, name))
            });
        if let Some((import, entry, name)) = found {
            redirect_bytes = redirect_bytes
                .saturating_add(import_name_bytes(import))
                .saturating_add(name.len() as u64);
            redirects.push((import, entry, name, value));
        } else {
            ordinary.push((iat_rva, value));
        }
    }
    let mut out = fold(resolve_slots(
        ordinary,
        &table,
        exports_of,
        &checkpoint,
        Keep::Names,
        base,
    )?);
    // Ordinary names have already been charged by resolve_slots. Refuse
    // the combined charge before cloning any captured redirect names.
    let bytes = out
        .imports
        .iter()
        .map(import_name_bytes)
        .chain(
            out.aliases
                .iter()
                .flat_map(|(_, names)| names.iter().map(|n| n.len() as u64)),
        )
        .chain(
            out.unresolved
                .iter()
                .filter_map(|slot| slot.module.as_ref().map(|n| n.len() as u64)),
        )
        .fold(redirect_bytes, u64::saturating_add);
    if bytes > MAX_IMPORT_NAME_BYTES as u64 {
        return Err(PeImportsRebuildError::NameBytesAboveCeiling {
            base,
            bytes,
            cap: MAX_IMPORT_NAME_BYTES,
        });
    }
    for (import, entry, name, value) in redirects {
        out.imports.push(import.clone());
        out.shim_redirects.push(ShimRedirect {
            iat_rva: import.iat_rva,
            value,
            shim_module: name.to_string(),
            shim_base: entry.base,
            shim_size: entry.size,
            ldr_entry: entry.entry,
            ldr_flags: entry.flags,
        });
    }
    out.imports.sort_by_key(|import| import.iat_rva);
    Ok(out)
}

fn import_name_bytes(import: &PeImport) -> u64 {
    (import.library.len() as u64).saturating_add(match &import.name {
        ImportName::Named(name) => name.len() as u64,
        ImportName::Ordinal(_) => 0,
    })
}

fn shim_name(entry: &LdrEntry) -> Option<&str> {
    let name = if entry.name.is_empty() {
        &entry.full_name
    } else {
        &entry.name
    };
    name.rsplit(['\\', '/'])
        .next()
        .filter(|name| !name.is_empty())
}
