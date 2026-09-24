//! The versioned facade VectRE imports: one module, one number, one record.
//!
//! VectRE request R11 (`docs/handoff/2026-09-23-remu64-requests.md` in the
//! VectRE repository, task R11 here). Before this module `vect-image` named
//! eleven rdex modules and the crate root directly and `vect-ui` two more
//! paths, so a change that touched what VectRE relies on could land anywhere
//! in rdex. This module is the one place it now shows up: **import from
//! `rdex::facts`**, and a change to what this module offers moves
//! [`FACTS_VERSION`].
//!
//! # What it is, and what it is not
//!
//! * **Re-exports only.** Every item below is a `pub use` of the item that
//!   defines the behaviour, from the module that defines it. Nothing here is a
//!   wrapper, an alias or a second signature, so the facade cannot drift from
//!   the modules: it *is* them, and a path that stops resolving is a compile
//!   error in this file. The one item defined here is [`FACTS_VERSION`].
//! * **Additive to the old paths.** `rdex::pe_image::PeImage`,
//!   `rdex::Frame` and the rest keep working; VectRE moves its imports at its
//!   own pace.
//! * **What is in it:** every item VectRE's sources name from rdex (pinned in
//!   `rdex/tests/vectre_imports.recorded` with the date and commit it was
//!   taken from); the readers VectRE asked for on 2026-09-23 and that landed
//!   since (R2's imports out of memory with their notes and typed errors, R4's
//!   [`CapturedRegion`] and [`ProtectionSource`]); the typed-error doors of
//!   the readers VectRE already calls (a typed refusal instead of
//!   `anyhow::Error::downcast_ref`, VectRE's IMG-6); and the rdex types one
//!   field or one signature away from those, which VectRE's code handles
//!   without naming ([`ModuleInfo`] out of `list_modules`, [`ModuleHit`] and
//!   [`WalkStop`] inside a [`Frame`], [`Refusal`] inside [`Diagnostics`],
//!   [`PtrTable`] out of [`pointer_tables_with_diagnostics`], …). Two items
//!   are remu64's rather than rdex's — [`MemoryTrait`] and [`Permission`] —
//!   because the signatures here take and return them, and a facade whose
//!   signatures name types it cannot supply is not one place.
//! * **What is not in it:** deeper payloads (the class and vtable ids inside a
//!   [`TableShape`], the jump-table sites, the unwind codes), the emulator and
//!   the executor (VectRE does not run guest code through rdex), and every
//!   reader VectRE does not call. Each stays reachable at its module path; if
//!   VectRE starts naming one, it comes in here with a version bump.
//!
//! # The version, and the instrument behind it
//!
//! `rdex/facts.recorded` is the history of this module's item set: one
//! `version N additive <date>` or `version N breaking: <why>` block per
//! version, each listing the paths it added (`+`) and removed (`-`). The test
//! `rdex/tests/facts_test.rs` parses this file's `pub use` lines, folds the
//! record's blocks, and is red unless the two sets are equal and the record's
//! last version is [`FACTS_VERSION`]. So an item added or removed here without
//! a new block and a new number is red; a new number without a change is red
//! (an empty block); a removal in a block not marked `breaking:` is red. The
//! parser accepts only what this file is made of — comments, `pub use` of
//! named items, and the one constant — and is red on anything else (a glob, a
//! rename, a `#[cfg]`, a `pub fn`), because each of those would make the
//! parsed set and the compiled set two different things.
//!
//! What the test cannot see: an existing block edited in place, rather than a
//! new block appended. That is a modified line in a reviewed diff, not an
//! accident; the rule is in `docs/VECTRE-HANDOFF.md` §6. Removing an item
//! from this module is also a break `cargo semver-checks` reports (the gate's
//! `api` step), once `rdex/semver-baseline.rev` names a commit that has it.

/// The version of this module's item set. It moves by one every time an item
/// is added to or removed from [`facts`](self), and `rdex/facts.recorded` says
/// what each version changed.
///
/// A consumer that wants to hear about every change can pin it at compile
/// time: `const _: () = assert!(rdex::facts::FACTS_VERSION == 1);`.
pub const FACTS_VERSION: u32 = 1;

// ── PE image: loading a file, the headers of a mapped one ──────────────────
pub use crate::limits::MAX_IMAGE_SIZE;
pub use crate::pe_image::{MappedHeaders, PeImage, PeLoadError, mapped_headers};
pub use crate::pe_inspect::PeInspect;

// ── Exports: of a file, of a module mapped in a dump ───────────────────────
pub use crate::pe_exports::{
    PeExport, PeExportTarget, PeExportsError, read_pe_exports, read_pe_exports_from_memory,
    read_pe_exports_from_memory_typed, read_pe_exports_typed,
};

// ── Imports and delay imports: of a file, of a module mapped in a dump (R2) ─
pub use crate::pe_imports::{
    ImportName, ImportNote, PeImport, PeImportsError, read_pe_delay_imports,
    read_pe_delay_imports_from_memory, read_pe_delay_imports_from_memory_typed,
    read_pe_delay_imports_typed, read_pe_delay_imports_with_diagnostics, read_pe_imports,
    read_pe_imports_from_memory, read_pe_imports_from_memory_typed,
    read_pe_imports_from_memory_with_notes, read_pe_imports_from_memory_with_notes_typed,
    read_pe_imports_typed, read_pe_imports_with_diagnostics, read_pe_imports_with_notes,
    read_pe_imports_with_notes_typed,
};

// ── Exception directory: `.pdata`, chains, handler names ───────────────────
pub use crate::pe_exception::{
    HandlerNames, PeExceptionError, PeRuntimeFunction, chain_parent, read_pe_exception_directory,
    read_pe_exception_directory_from_memory, read_pe_exception_directory_from_memory_typed,
    read_pe_exception_directory_typed,
};

// ── Seeds: entry points, scope and C++ EH funclets, pointer tables ─────────
pub use crate::pe_seeds::{
    CxxFuncletKind, EntryKind, Seed, cxx_seeds, entry_points_with_diagnostics, scope_seeds,
};
pub use crate::pointer_tables::{
    PointerTablesError, PtrTable, TableEnd, TableShape, pointer_tables_with_diagnostics,
};

// ── Minidump: the loader, its captured memory (R4), its streams ────────────
pub use crate::minidump_loader::{ExceptionRecord, MinidumpLoader};
pub use crate::minidump_memory::{CapturedRegion, ProtectionSource};
pub use crate::minidump_streams::MiscInfo;

// ── Minidump: call stacks, the crash, hidden modules ───────────────────────
pub use crate::call_stack::{Frame, FrameKind, WalkStop};
pub use crate::minidump_modules::{CrashSummary, HiddenEvidence, HiddenModule};
pub use crate::peb::LdrList;

// ── Process: what a dump (or any process source) answers ───────────────────
pub use crate::process_trait::{
    HandleEntry, ModuleHit, ModuleInfo, ProcessArchitecture, ProcessTrait, VmMemory,
};

// ── Diagnostics: what a reader skipped, noted or refused ───────────────────
pub use crate::diagnostics::{Diagnostics, Refusal, Severity};

// ── Memory: remu64's two types the signatures above take and return ────────
pub use remu64::memory::{MemoryTrait, Permission};
