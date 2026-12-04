//! Reading a mapped PE's import directory, and binding it to the emulated
//! Windows layer's `INT3` trampolines.
//!
//! # Why this is not part of the load
//!
//! [`PeImage`] maps and relocates; it does not bind. The reason is stated in its
//! own header and repeated here because it decides the shape of this module: an
//! import resolves to a *trampoline address*, and the trampoline region does not
//! exist until [`WindowsEnvironment::install`](crate::WindowsEnvironment::install) has probed the guest address
//! space for somewhere to put it. So binding is
//! [`FunctionExecutor::bind_pe_imports`](crate::FunctionExecutor::bind_pe_imports), run **after**
//! [`install_windows_environment`](crate::FunctionExecutor::install_windows_environment),
//! and there is no ordering in which `PeProcess::open` could have done it.
//!
//! # Every import gets a trampoline, including the ones with no shim
//!
//! This is the load-bearing decision, and it is the one `winapi/loader.rs`
//! already argues for `LoadLibraryA` and `GetProcAddress`. An import this layer
//! does not implement is [`declare`](crate::WindowsEnvironment::declare)d: it gets a
//! real, non-null, callable address with no handler behind it. The load
//! therefore succeeds, and the failure — when it comes — comes at the **call
//! site**, from [`WindowsEnvironment::on_interrupt`](crate::WindowsEnvironment::on_interrupt), naming the API.
//!
//! The alternative, leaving the IAT slot at whatever the file put there or
//! zeroing it, is worse in a way that is easy to underrate. A guest that calls
//! through a null slot faults at address zero, which names nothing; a guest that
//! *checks* the slot first — and plenty do, because on Windows a failed
//! `GetProcAddress` is a routine, handled outcome — takes its fallback path and
//! returns a confidently wrong answer whose cause appears nowhere in the run.
//!
//! **The unshimmed case is the common case, not the exotic one.** The
//! environment registers 86 shims, and `remu64-coverage --imports --have <list>`
//! puts them at 36.6% of sampled entry points with a median gap of one — that
//! is, the median entry point reaches an API nobody has written yet after one
//! call. A binder that only worked for imports with handlers would work for a
//! minority of real images. So the declared path is the one the tests in
//! `rdex/tests/pe_imports_test.rs` spend most of their effort on.
//!
//! # Where the bound addresses live, and why that is the opposite of relocations
//!
//! Relocations are applied into the image [`PeProcess`](crate::PeProcess) owns,
//! *before* the memory is handed out, because
//! [`reset_for_reuse`](crate::FunctionExecutor::reset_for_reuse) resets the CoW overlay
//! to the base and an unrelocated image is silently wrong.
//!
//! The IAT is written the other way round — through the engine, into the
//! overlay — and that is not an inconsistency, because the two have opposite
//! failure modes:
//!
//! - It **has** to be. The trampoline addresses do not exist until the
//!   environment is installed, and the environment is installed against an
//!   engine that is already holding the process memory behind an `Rc`.
//! - `reset_for_reuse` drops the environment along with the overlay, and says
//!   so, so a caller that resets must re-install and re-bind. The state after a
//!   reset is *consistent*: no trampolines, and no IAT pointing at any.
//! - And an IAT that was not re-bound is **loud**. The slot holds what the file
//!   held — the RVA of a hint/name entry, a small number — so a call through it
//!   jumps to an unmapped low address and the run stops naming it. Compare an
//!   unrelocated image, where every pointer is a plausible address inside a
//!   plausible module and the guest runs on for thousands of instructions.
//!
//! `rdex/tests/pe_process_test.rs` pins both halves: the relocated value
//! survives a reset, and the bound IAT does not.
//!
//! # Divergence from Windows
//!
//! - Nothing is resolved against a real export table, because no dependent DLL
//!   is loaded (Stage 5 non-goal). The `library` field is carried through for
//!   diagnostics and for the `LIBRARY#ordinal` naming below, and is otherwise
//!   not used to disambiguate: the trampoline table is keyed by API name alone,
//!   so two libraries exporting the same name would share a slot. None of the
//!   86 shims collide that way.
//! - A **forwarded** export is therefore not followed. On Windows,
//!   `kernel32!HeapAlloc` is a forwarder string `"NTDLL.RtlAllocateHeap"` and
//!   the loader resolves it in a second lookup; here `HeapAlloc` and
//!   `RtlAllocateHeap` are simply two names that happen to have the same
//!   handler registered, which produces the same behaviour by a different
//!   route. [`PeSymbolizer::forwarder`](crate::pe_symbolizer::PeSymbolizer) is
//!   what a future binder that *does* walk a real export table would use; it is
//!   not needed while there is no second module to walk into.
//! - **Bound imports** (`IMAGE_DIRECTORY_ENTRY_BOUND_IMPORT`) are ignored, which
//!   is exactly what Windows does when the bind is stale — and every bind is
//!   stale here, because the addresses in it name a `kernel32` this process does
//!   not have. The IAT is rewritten from the name table regardless.
//! - **Delay-load** imports are enumerated by [`read_pe_delay_imports`]. Binding
//!   them into the IAT is optional via [`FunctionExecutor::bind_pe_delay_imports`](crate::FunctionExecutor::bind_pe_delay_imports):
//!   real Windows fills those slots lazily through a helper that calls
//!   `LoadLibrary`/`GetProcAddress`, and that path still works here. Eager bind
//!   is for analysis hosts and images that expect every delay slot to be live
//!   before the first call.
//!
//! # A module in guest memory
//!
//! [`read_pe_imports_from_memory`] and [`read_pe_delay_imports_from_memory`]
//! (task R2, VectRE request R2) read a module a minidump or an engine holds,
//! through the same two walks the file readers use. They read what the image
//! **declares**, not what the loader bound: the names come from the lookup
//! tables, API-set contracts and forwarded names stay as the image spelled
//! them, and the one case where memory cannot say what the file says — a
//! descriptor with no lookup table, whose only name table the loader
//! overwrote — is counted and noted ([`ImportNote`]), not guessed at.
//!
//! # The width, and X6
//!
//! [`ThunkWidth`] is where the genericity decision recorded on
//! [`PeProcess`](crate::PeProcess) actually lands. See that type.

use core::fmt;

use anyhow::Result;
use object::pe;
use remu64::memory::MemoryTrait;

use crate::diagnostics::{self, Diagnostics, Refusal};
use crate::limits::{
    MAX_IAT_SLOTS, MAX_IMPORT_DESCRIPTORS, MAX_IMPORT_NAME_BYTES, MAX_IMPORT_NAME_LENGTH,
};
use crate::module_source::{MappedModule, ModuleSource, read_rva};
use crate::pe_exports::{TaintedRead, ZeroFilledRead, tainted_by_truncation};
use crate::pe_image::{ImageSource, PeImage};
use crate::pe_ordinals::name_of;

/// How wide one entry of an import lookup table, and therefore one IAT slot,
/// is.
///
/// # This is the whole of X6's genericity, reduced to a value
///
/// Production item X6 says a binder written for PE32+ "writes an 8-byte
/// trampoline address into a 4-byte IAT slot and **silently overwrites the next
/// import**, so the guest calls the wrong API with the right arguments". That
/// bug is born at one instruction — the store into the slot — and the defence
/// has to be there and not in a type parameter three layers up that
/// `&dyn ProcessTrait` erases anyway. The argument in full is on
/// [`PeProcess`](crate::PeProcess).
///
/// So: the width is read from the image's own optional-header magic, carried as
/// a value, and it decides three separate things that all have to agree —
///
/// 1. **the stride of the thunk walk**, by dispatching into `object`'s
///    already-generic [`ImportThunkList::next`](object::read::pe::ImportThunkList::next);
/// 2. **which bit is the ordinal flag** — bit 63 at 64-bit, bit **31** at
///    32-bit — which comes free from the same dispatch, because
///    `object`'s [`ImageThunkData`](object::read::pe::ImageThunkData) implementations encode it;
/// 3. **how many bytes the store writes**, and therefore whether a given
///    trampoline address may be stored at all.
///
/// Point 3 is the one that fails loudly: [`ThunkWidth::encode`] refuses an
/// address that does not fit, naming it, rather than truncating. It used to be
/// the *only* defence, and it meant a PE32 image could not be bound at all,
/// because the trampoline band was above 4 GiB. Stage 6.2 built the 32-bit band
/// and X6 made [`PeProcess`](crate::PeProcess) report `X86`, so
/// [`WindowsEnvironment::from_process`](crate::WindowsEnvironment::from_process) now places the trampolines at
/// `0x7040_0000` for a 32-bit guest and every slot fits by construction. **The
/// refusal stays**, because a loud backstop for an invariant is not redundant
/// with the invariant — it is what turns a future band that moved into a
/// message naming the address instead of a guest calling one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ThunkWidth {
    /// PE32: 4-byte thunks, ordinal flag at bit 31.
    Bits32,
    /// PE32+: 8-byte thunks, ordinal flag at bit 63.
    Bits64,
}

impl ThunkWidth {
    /// The width the image's `Machine` implies.
    ///
    /// Read off [`PeImage::is_64_bit`], which `PeImage` derived from the
    /// `Machine` field *after* checking it against the optional header's own
    /// width — so there is one statement of the image's architecture here, not
    /// two that could disagree.
    pub fn of(image: &PeImage) -> Self {
        if image.is_64_bit() {
            ThunkWidth::Bits64
        } else {
            ThunkWidth::Bits32
        }
    }

    /// The width a module source's optional header declares — for a
    /// [`PeImage`], [`of`](Self::of)'s answer.
    pub(crate) fn of_source<S: ModuleSource + ?Sized>(source: &S) -> Self {
        if source.is_pe32_plus() {
            ThunkWidth::Bits64
        } else {
            ThunkWidth::Bits32
        }
    }

    /// Bytes one thunk, and one IAT slot, occupies.
    pub fn bytes(self) -> usize {
        match self {
            ThunkWidth::Bits32 => 4,
            ThunkWidth::Bits64 => 8,
        }
    }

    /// The bit that marks an import-by-ordinal at this width. Bit 31 at 32-bit
    /// and bit 63 at 64-bit — the single most quoted difference between the two
    /// import formats, and the reason a 64-bit reader run over a 32-bit table
    /// mistakes every ordinal import for a name at a wild RVA.
    pub fn ordinal_flag(self) -> u64 {
        match self {
            ThunkWidth::Bits32 => pe::IMAGE_ORDINAL_FLAG32 as u64,
            ThunkWidth::Bits64 => pe::IMAGE_ORDINAL_FLAG64,
        }
    }

    /// `address` as the bytes that go into one IAT slot, or an error naming the
    /// address if it does not fit.
    ///
    /// **The refusal is the point.** A silent `as u32` here is X6's bullet
    /// happening: the low half of the trampoline address lands in this slot and
    /// nothing at all lands in the next one, which keeps whatever the file put
    /// there — so the guest calls *some* address for an import it did not name.
    /// The failure would appear as the wrong API running with the right
    /// arguments, at a call site that looks correct.
    pub fn encode(self, address: u64) -> Result<Vec<u8>> {
        match self {
            ThunkWidth::Bits64 => Ok(address.to_le_bytes().to_vec()),
            ThunkWidth::Bits32 => {
                let narrowed = u32::try_from(address).map_err(|_| {
                    anyhow::anyhow!(
                        "{address:#x} does not fit in a PE32 import address table slot, which is \
                         4 bytes wide. Storing it would write the low half here and leave the \
                         next import's slot holding whatever the file put there, so the guest \
                         would call an API it never named. A 32-bit guest's trampolines come from \
                         `AddressSpaceLayout::for_architecture(X86)`, whose whole band is below \
                         4 GiB — so an address this high means the environment was built for a \
                         64-bit layout and this image is not one"
                    )
                })?;
                Ok(narrowed.to_le_bytes().to_vec())
            }
        }
    }
}

/// What an import names.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum ImportName {
    /// Imported by name, from the hint/name table.
    Named(String),
    /// Imported by ordinal. The name is not in the file at all — resolving it
    /// needs the exporting module's export directory, and Stage 5 loads none.
    Ordinal(u16),
}

/// One entry of one import descriptor: which library, what it names, and which
/// IAT slot the loader is expected to fill.
///
/// `serde` behind the feature since wave 6 task 7: the rebuilt lists of
/// `pe_imports_rebuild` carry these and a consumer caches them.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct PeImport {
    /// The library name exactly as the descriptor spells it, e.g.
    /// `"KERNEL32.dll"`.
    pub library: String,
    /// What this import names.
    pub name: ImportName,
    /// RVA of this import's slot in the import *address* table — the one the
    /// loader writes and the one guest code calls through.
    pub iat_rva: u32,
}

impl PeImport {
    /// The name this import is given a trampoline under.
    ///
    /// For a named import that is the name, unchanged, because the trampoline
    /// table is keyed by API name and that is what a shim is registered as and
    /// what `GetProcAddress` will be asked for.
    ///
    /// For an **ordinal** import there is no name in the file. A few libraries have
    /// kept their numbers in every Windows, so theirs have the name of the function;
    /// for any other the key is `"LIBRARY#42"`. That is not a guess at what the API is called — it is a
    /// refusal to guess, spelled so that the eventual call-site failure names
    /// the library and the ordinal, which together are the only identification
    /// the image actually carries. Failing the *load* instead would refuse an
    /// image over an import the guest may never call; a null slot would send it
    /// down its error path. This is the same argument as the unimplemented case,
    /// one step further along.
    pub fn trampoline_name(&self) -> String {
        let known = match &self.name {
            ImportName::Named(_) => None,
            ImportName::Ordinal(ordinal) => name_of(&self.library, *ordinal),
        };
        known.map_or_else(|| self.name_in_file(), str::to_string)
    }

    /// What the file itself says: the name, or `"LIBRARY#42"`.
    fn name_in_file(&self) -> String {
        match &self.name {
            ImportName::Named(name) => name.clone(),
            ImportName::Ordinal(ordinal) => format!("{}#{}", self.library, ordinal),
        }
    }
}

/// One import after binding.
#[derive(Clone, Debug)]
pub struct BoundImport {
    /// What the image imported.
    pub import: PeImport,
    /// The name its trampoline is registered under — see
    /// [`PeImport::trampoline_name`].
    pub name: String,
    /// Absolute address of the IAT slot that was written.
    pub iat_address: u64,
    /// The trampoline address written into it.
    pub trampoline: u64,
    /// Whether a Rust handler stands behind that trampoline. `false` is the
    /// ordinary case, not an error: the slot is real and non-null, and calling
    /// it is what fails, naming the API.
    pub implemented: bool,
}

/// What [`FunctionExecutor::bind_pe_imports`](crate::FunctionExecutor::bind_pe_imports) did.
#[derive(Clone, Debug, Default)]
pub struct ImportBinding {
    pub(crate) entries: Vec<BoundImport>,
}

impl ImportBinding {
    /// Every import that was bound, in the order the import directory lists
    /// them.
    pub fn entries(&self) -> &[BoundImport] {
        &self.entries
    }

    /// How many imports were bound.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether the image imported nothing at all.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// The names that got a trampoline but no handler, sorted and deduplicated.
    ///
    /// This is the honest statement of how much of the image the environment can
    /// actually service, and a caller that wants to know *before* running
    /// something should print it. It is the list a run may still die on, one
    /// name at a time.
    pub fn unimplemented_names(&self) -> Vec<&str> {
        let mut names: Vec<&str> = self
            .entries
            .iter()
            .filter(|entry| !entry.implemented)
            .map(|entry| entry.name.as_str())
            .collect();
        names.sort_unstable();
        names.dedup();
        names
    }

    /// The trampoline address bound for `name`, if it was bound.
    pub fn trampoline_of(&self, name: &str) -> Option<u64> {
        self.entries
            .iter()
            .find(|entry| entry.name.eq_ignore_ascii_case(name))
            .map(|entry| entry.trampoline)
    }

    /// The IAT slot address bound for `name`, if it was bound.
    pub fn iat_address_of(&self, name: &str) -> Option<u64> {
        self.entries
            .iter()
            .find(|entry| entry.name.eq_ignore_ascii_case(name))
            .map(|entry| entry.iat_address)
    }
}

/// Read the import directory of a mapped image.
///
/// Works at both widths; it is the function
/// `rdex/tests/pe_imports_test.rs` runs over a PE32 fixture to check the 4-byte
/// half of X6 without a 32-bit process layer existing.
///
/// An image with no import directory returns an empty list rather than an
/// error: a `.dll` that imports nothing is unusual but legal, and the caller
/// that wanted imports will notice it got none.
///
/// **Import directory size.** Windows walks the import descriptor chain by RVA
/// and ignores the directory *size* field. This module uses
/// [`PeImage::data_directory_rva`] so a zero-size import directory is still
/// bound, matching that behaviour.
///
/// # Which thunk list the names come from
///
/// `OriginalFirstThunk` (the import *lookup* table) when the descriptor has
/// one, and `FirstThunk` otherwise. Both are laid out identically; the
/// difference is that the loader overwrites `FirstThunk` and leaves
/// `OriginalFirstThunk` alone, so an image that has been bound already has
/// addresses in the second. Some linkers — and most hand-built images — emit
/// only `FirstThunk`, so the fallback is not a corner case.
///
/// The IAT slot is always `FirstThunk + index * width`, whichever list the name
/// came from. Reading the names from one table and writing to the other is the
/// whole mechanism.
///
/// # The slots are checked against `IMAGE_DIRECTORY_ENTRY_IAT`
///
/// Directory 12 is the linker's own statement of where the import address
/// table is — `(RVA, size)` of the range the loader will write — and it is
/// emitted independently of the descriptor chain this walk follows. When the
/// image declares one (RVA and size both non-zero), every slot this function
/// hands back must lie inside it, or the image is refused naming the slot,
/// the import and the directory's range. A slot outside the declared IAT is
/// a descriptor whose `FirstThunk` points somewhere the linker never meant
/// the loader to write, which is a corrupt or patched import table, and
/// binding it would store a trampoline address into whatever is there.
///
/// An image with **no** IAT directory is walked without the check. A linker
/// is not obliged to emit the directory — `pe_process_host_oracle.rs`'s
/// 32-bit sample prints which of its images declare none (measured
/// 2026-09-18: none of the 42 that import anything, and every one of the
/// 15,154 slots read from them lay inside its directory, as did the 896 of
/// the four x64 reference DLLs) — and the descriptor chain is the authority
/// Windows itself uses; the directory is the cross-check, not the source.
/// Only the import directory's slots are held to it: the delay-load table
/// ([`read_pe_delay_imports`]) names its own IAT per descriptor, and linkers
/// place that one outside directory 12.
///
/// The check was owed since `pe_process_host_oracle.rs::the_import_slots_we_read_agree_with_the_linkers_own_iat_directory`
/// first made the same comparison from the outside over four System32 DLLs:
/// a reader that can be *shown* right against the directory can also be
/// *held* to it, and holding it there turns a wrong thunk width on a real
/// image into a refusal at load instead of a plausible slot the guest calls.
///
/// # One core, two backings (task R2)
///
/// Since task R2 this is the import core `walk_imports` over the file's
/// mapped image, and [`read_pe_imports_from_memory`] is the same core over
/// guest memory; since task ARCH-AUDIT-3b it is one body over the crate's
/// module source, every byte read through its one rule for holes, so a page
/// an image read back out of memory did not hold is refused as the memory
/// refuses it rather than read as zeros. The
/// one rule that differs between the backings — a descriptor with no lookup
/// table — is argued there. **An image whose bytes came out of a process**
/// — [`PeImage::from_mapped_memory`] ([`ImageSource::Mapped`]) or a
/// consumer's dump copy ([`ImageSource::Dump`]) — is read as memory, not as
/// a file (R2 fix round 1, I1): its `FirstThunk` is bound, so a descriptor
/// with no lookup table is noted ([`read_pe_imports_with_notes`]), never
/// named out of an address.
///
/// Until R2 this reader went through `object`'s `ImportTable`; the core
/// reads by RVA with the loader's rules instead, and the five places that
/// changes an answer are all refusals of input `object` accepted:
///
/// 1. a thunk list ends at a thunk whose **whole** value is zero (`object`
///    stopped at one whose low 31 bits were);
/// 2. a named thunk whose value does not fit a 32-bit RVA is refused naming
///    it ([`PeImportsError::ThunkNotAnRva`]; `object` masked it to 31 bits);
/// 3. a library or import name longer than [`MAX_IMPORT_NAME_LENGTH`] is
///    refused, as the export readers refuse theirs;
/// 4. a hint/name entry whose name is empty is refused
///    ([`PeImportsError::EmptyImportName`]; the old reader answered
///    `Named("")` — R2 fix round 1, I2);
/// 5. a descriptor the file says was bound (`TimeDateStamp != 0`) that has
///    no lookup table is refused
///    ([`PeImportsError::BoundWithoutLookupTable`]): its `FirstThunk` holds
///    addresses and no table holds the names (R2 fix round 1, M4; measured
///    2026-09-23: none of the 548 descriptors without a lookup table on
///    this host is marked bound).
///
/// Held to `object` 0.40's reader over every System32 and SysWOW64 image it
/// parses by `pe_imports_memory_host_oracle.rs`
/// (`the_core_reads_what_objects_import_reader_reads_on_every_system_image`).
pub fn read_pe_imports(image: &PeImage) -> Result<Vec<PeImport>> {
    read_pe_imports_typed(image).map_err(anyhow::Error::from)
}

/// [`read_pe_imports`] with its refusal typed (task R2): the implementation
/// the `anyhow` door wraps, and the same core
/// [`read_pe_imports_from_memory_typed`] runs over guest memory.
pub fn read_pe_imports_typed(
    image: &PeImage,
) -> std::result::Result<Vec<PeImport>, PeImportsError> {
    read_pe_imports_with_notes_typed(image).map(|(imports, _)| imports)
}

/// [`read_pe_imports`], with every descriptor whose slots could not be named
/// said — which happens only for an image read back from memory (R2 fix
/// round 1, I1).
pub fn read_pe_imports_with_notes(image: &PeImage) -> Result<(Vec<PeImport>, Vec<ImportNote>)> {
    read_pe_imports_with_notes_typed(image).map_err(anyhow::Error::from)
}

/// [`read_pe_imports_with_notes`] with its refusal typed.
pub fn read_pe_imports_with_notes_typed(
    image: &PeImage,
) -> std::result::Result<(Vec<PeImport>, Vec<ImportNote>), PeImportsError> {
    walk_image_imports(image).map(|walk| (walk.imports, walk.notes))
}

/// [`read_pe_imports_typed`] with everything the walk found as a
/// [`Diagnostics`] (R2 fix round 1, I1 and M3): one `Degraded`
/// [`diagnostics::IMPORT_DESCRIPTOR_UNNAMED`] (`PE0120`) entry per
/// descriptor an image read back from memory could not name, one `Degraded`
/// `PE0121` for the descriptor the chain ended at short of its terminator
/// (task R38.2), and — over an
/// image loaded under `TruncatedFilePolicy::MapWhatIsThere` — one
/// `Degraded` `PE0016` entry per table or string read from a zeroed tail,
/// as [`crate::pe_exports::read_pe_exports_with_diagnostics`] reports its
/// own.
pub fn read_pe_imports_with_diagnostics(
    image: &PeImage,
) -> std::result::Result<(Vec<PeImport>, Diagnostics), PeImportsError> {
    let (imports, notes, tainted) = read_pe_imports_with_notes_and_tainted(image)?;
    Ok((imports, imports_diagnostics(&notes, tainted)))
}

/// One walk, kept whole: the imports, their notes, and the `PE0016` entries
/// of the reads from a zeroed tail — what [`crate::parsed_image::ParsedImage`]
/// holds, so a reader over it can say what
/// [`read_pe_imports_with_diagnostics`] says without a second walk (task
/// FACADE2).
pub(crate) fn read_pe_imports_with_notes_and_tainted(
    image: &PeImage,
) -> std::result::Result<(Vec<PeImport>, Vec<ImportNote>, Diagnostics), PeImportsError> {
    let walk = walk_image_imports(image)?;
    let mut tainted = Diagnostics::new();
    push_tainted(
        &mut tainted,
        image,
        &tainted_by_truncation(image, &walk.zero_filled),
    );
    Ok((walk.imports, walk.notes, tainted))
}

/// What [`read_pe_imports_with_diagnostics`] reports for a walk: one
/// `Degraded` entry per note (`PE0120`, `PE0121`), in note order, then the
/// `PE0016` entries.
pub(crate) fn imports_diagnostics(notes: &[ImportNote], tainted: Diagnostics) -> Diagnostics {
    let mut found = Diagnostics::new();
    for note in notes {
        found.push(Refusal::from(note));
    }
    found.entries.extend(tainted.entries);
    found
}

/// The import walk over a [`PeImage`], by the backing its source is.
fn walk_image_imports(image: &PeImage) -> Walk<ImportWalk> {
    #[cfg(test)]
    crate::parsed_image::reads::imports();
    imports_of(image, Backing::of(image))
}

/// The import directory of `source`, found by the loader's rule — the slot's
/// RVA, whatever its size ([`ModuleSource::directory_rva`]) — and held to
/// `IMAGE_DIRECTORY_ENTRY_IAT` when the source declares one.
fn imports_of<S: ModuleSource + ?Sized>(source: &S, backing: Backing) -> Walk<ImportWalk> {
    imports_mode::<S, false>(source, backing, &mut |_| {})
}

fn imports_mode<S: ModuleSource + ?Sized, const COUNT: bool>(
    source: &S,
    backing: Backing,
    slot: &mut dyn FnMut(u32),
) -> Walk<ImportWalk> {
    let Some(directory_rva) = source
        .directory_rva(pe::IMAGE_DIRECTORY_ENTRY_IMPORT)
        .map_err(headers)?
    else {
        return Ok(ImportWalk {
            imports: Vec::new(),
            notes: Vec::new(),
            zero_filled: Vec::new(),
        });
    };
    let iat_directory = source
        .directory(pe::IMAGE_DIRECTORY_ENTRY_IAT)
        .map_err(headers)?;
    walk_imports::<S, COUNT>(
        source,
        ThunkWidth::of_source(source),
        directory_rva,
        iat_directory,
        backing,
        slot,
    )
}

/// The delay-load import directory of `source`, found by its RVA as the
/// import directory is.
fn delay_imports_of<S: ModuleSource + ?Sized>(source: &S) -> Walk<ImportWalk> {
    delay_imports_mode::<S, false>(source, &mut |_| {})
}

fn delay_imports_mode<S: ModuleSource + ?Sized, const COUNT: bool>(
    source: &S,
    slot: &mut dyn FnMut(u32),
) -> Walk<ImportWalk> {
    let Some(directory_rva) = source
        .directory_rva(pe::IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT)
        .map_err(headers)?
    else {
        return Ok(ImportWalk {
            imports: Vec::new(),
            notes: Vec::new(),
            zero_filled: Vec::new(),
        });
    };
    if COUNT {
        walk_delay_mode::<S, COUNT>(source, ThunkWidth::of_source(source), directory_rva, slot)
    } else {
        walk_delay_imports(source, ThunkWidth::of_source(source), directory_rva)
    }
}

/// A header or slot refusal of a module in guest memory, as
/// [`PeImportsError::Headers`].
fn headers(error: anyhow::Error) -> PeImportsError {
    PeImportsError::Headers {
        reason: format!("{error:#}"),
    }
}

/// One `Degraded` `PE0016` entry per read from a zeroed tail, naming the
/// section — the export core's shape.
fn push_tainted(found: &mut Diagnostics, image: &PeImage, tainted: &[TaintedRead]) {
    for read in tainted {
        let (tail_rva, tail_len) = read.range;
        let section = image
            .sections()
            .iter()
            .find(|s| s.rva <= tail_rva && tail_rva < s.end_rva())
            .map(|s| s.name.clone())
            .unwrap_or_else(|| "no section".to_string());
        found.push(Refusal::degraded(
            format!("section {section}"),
            format!(
                "{} at RVA {:#x} ({:#x} bytes) overlaps RVA {tail_rva:#x}..{:#x} of section `{section}`, which is zero because the file ended inside it (PE0008): what was read there is zeros, not the file",
                read.what,
                read.rva,
                read.size,
                u64::from(tail_rva) + u64::from(tail_len)
            ),
            diagnostics::READ_FROM_TRUNCATED_TAIL,
        ));
    }
}

/// Read the delay-load import directory into the same [`PeImport`] shape as
/// [`read_pe_imports`].
///
/// Only RVA-based delay-load tables (`IMAGE_DELAYLOAD_RVA_BASED`) are accepted.
/// The older VA-based layout from early Visual C++ is refused by name rather
/// than half-parsed — measured 2026-09-23 (task R2): not one of the 26,688
/// delay-load descriptors of this host's `System32` and `SysWOW64` DLLs and
/// executables, nor of the 1,927 under `Program Files`, `Program Files (x86)`
/// and `ProgramData`, is VA-based. An image with no delay-load directory
/// returns an empty list.
pub fn read_pe_delay_imports(image: &PeImage) -> Result<Vec<PeImport>> {
    read_pe_delay_imports_typed(image).map_err(anyhow::Error::from)
}

/// [`read_pe_delay_imports`] with its refusal typed (task R2).
pub fn read_pe_delay_imports_typed(
    image: &PeImage,
) -> std::result::Result<Vec<PeImport>, PeImportsError> {
    read_pe_delay_imports_with_diagnostics(image).map(|(imports, _)| imports)
}

/// [`read_pe_delay_imports_typed`] with every descriptor left out
/// ([`ImportNote::DelayDescriptorSkipped`]) as a `Degraded` `PE0122` entry
/// (task R38.2), then every read from a zeroed tail as a `Degraded`
/// `PE0016` entry (R2 fix round 1, M3).
pub fn read_pe_delay_imports_with_diagnostics(
    image: &PeImage,
) -> std::result::Result<(Vec<PeImport>, Diagnostics), PeImportsError> {
    #[cfg(test)]
    crate::parsed_image::reads::delay_imports();
    let walk = delay_imports_of(image)?;
    let mut tainted = Diagnostics::new();
    push_tainted(
        &mut tainted,
        image,
        &tainted_by_truncation(image, &walk.zero_filled),
    );
    Ok((walk.imports, imports_diagnostics(&walk.notes, tainted)))
}

/// The import directory of the module **mapped in guest memory** at `base`
/// — a minidump's module, or one an engine holds — as [`read_pe_imports`]
/// reads it from the file: the same core over the module source the
/// export readers use, so the two readers return the same [`PeImport`]s in
/// the same order and can only differ where the backing does (task R2,
/// VectRE request R2).
///
/// # A loaded image's IAT is not where the names are
///
/// The loader overwrites every `FirstThunk` slot with the address it bound,
/// so in memory the names come **only** from `OriginalFirstThunk` (the
/// import lookup table), which the loader leaves alone. A descriptor that
/// has none — `OriginalFirstThunk == 0`, which the file reader falls back
/// from by reading the names out of `FirstThunk` — names nothing here:
/// what `FirstThunk` holds in memory is whatever was bound (a loaded
/// module's export, one of `rdex`'s trampolines), not a hint/name RVA. Its
/// slots are **not** guessed at and **not** listed; they are counted and
/// named by an [`ImportNote::NoNameTable`] from
/// [`read_pe_imports_from_memory_with_notes`], whose
/// [`iat_range`](ImportNote::iat_range) is exactly the range
/// [`crate::pe_imports_rebuild::rebuild_imports_from_memory`] resolves by
/// address through the loaded modules' exports. This door drops the notes,
/// as [`crate::pe_exports::read_pe_exports_from_memory`] drops its own; a
/// caller that must know every slot was named calls the `_with_notes` door.
///
/// How often that happens was measured on 2026-09-23 over this host: no
/// descriptor of the 130,512 in `System32` and `SysWOW64` (every `.dll` and
/// `.exe`, recursively) lacks a lookup table, and 548 of the 21,167 under
/// `Program Files`, `Program Files (x86)` and `ProgramData` do, in 48
/// images (one application's GTK runtime).
///
/// # What is reported as declared
///
/// `library` is the descriptor's string as the image spells it — an
/// API-set contract (`api-ms-win-core-heap-l1-1-0.dll`) stays a contract,
/// and a function forwarded by the exporting DLL stays the name the image
/// imported. Resolving either is a separate, composable step:
/// [`crate::apiset::ApiSetMap::resolve`] for the contract,
/// [`crate::pe_exports::resolve_forwarder_from`] for the forwarder.
///
/// # Refusals
///
/// Everything [`read_pe_imports`] refuses, typed as [`PeImportsError`];
/// headers that are not a PE's ([`PeImportsError::Headers`]); and a read
/// the memory cannot serve — a page a dump did not capture — as
/// [`PeImportsError::Unreadable`] naming what was being read, never as
/// zeros. Every RVA is checked against the mapped `SizeOfImage` before it
/// is read, every string against [`MAX_IMPORT_NAME_LENGTH`], the chain
/// against [`MAX_IMPORT_DESCRIPTORS`] and the directory's slots, named or
/// only counted, against [`MAX_IAT_SLOTS`].
pub fn read_pe_imports_from_memory(memory: &dyn MemoryTrait, base: u64) -> Result<Vec<PeImport>> {
    read_pe_imports_from_memory_typed(memory, base).map_err(anyhow::Error::from)
}

/// [`read_pe_imports_from_memory`] with its refusal typed.
pub fn read_pe_imports_from_memory_typed(
    memory: &dyn MemoryTrait,
    base: u64,
) -> std::result::Result<Vec<PeImport>, PeImportsError> {
    read_pe_imports_from_memory_with_notes_typed(memory, base).map(|(imports, _)| imports)
}

/// [`read_pe_imports_from_memory`], with every descriptor whose slots could
/// not be named ([`ImportNote::NoNameTable`]) said.
pub fn read_pe_imports_from_memory_with_notes(
    memory: &dyn MemoryTrait,
    base: u64,
) -> Result<(Vec<PeImport>, Vec<ImportNote>)> {
    read_pe_imports_from_memory_with_notes_typed(memory, base).map_err(anyhow::Error::from)
}

/// [`read_pe_imports_from_memory_with_notes`] with its refusal typed.
pub fn read_pe_imports_from_memory_with_notes_typed(
    memory: &dyn MemoryTrait,
    base: u64,
) -> std::result::Result<(Vec<PeImport>, Vec<ImportNote>), PeImportsError> {
    let module = MappedModule::new(memory, base).map_err(headers)?;
    imports_of(&module, Backing::Memory).map(|walk| (walk.imports, walk.notes))
}

/// The delay-load import directory of the module mapped in guest memory at
/// `base`, as [`read_pe_delay_imports`] reads it from the file: the same
/// core (task R2).
///
/// # Where memory differs from the file, and where it does not
///
/// The names come from the descriptor's own name table
/// (`ImportNameTableRVA`), which the delay helper never writes, so they
/// are the file's whether or not a slot has been snapped. The delay IAT
/// itself holds either the helper's thunk inside the image (not yet
/// called) or the resolved target (called once): neither is read here,
/// and `iat_rva` is the slot's RVA exactly as the file reader gives it —
/// the value in the slot is the caller's to read, and
/// [`crate::pe_imports_rebuild::rebuild_delay_imports_from_memory`] is the
/// reader that resolves a snapped one by address. RVA-based descriptors
/// only, as for the file; a descriptor with no name table is refused
/// ([`PeImportsError::DelayDescriptorIncomplete`]) in both backings — none
/// of the 28,615 delay-load descriptors measured on this host lacks one.
pub fn read_pe_delay_imports_from_memory(
    memory: &dyn MemoryTrait,
    base: u64,
) -> Result<Vec<PeImport>> {
    read_pe_delay_imports_from_memory_typed(memory, base).map_err(anyhow::Error::from)
}

/// [`read_pe_delay_imports_from_memory`] with its refusal typed.
///
/// The walk's zero-filled reads are dropped here, as they are by the
/// memory door of the import directory, and nothing is lost by it (E4,
/// task ARCH-AUDIT-3b): a memory answers no byte as zero fill it does not
/// hold — [`MemoryTrait::stretch_at`] has no `Unmapped` or `Truncated`
/// state — so a walk over one records none.
pub fn read_pe_delay_imports_from_memory_typed(
    memory: &dyn MemoryTrait,
    base: u64,
) -> std::result::Result<Vec<PeImport>, PeImportsError> {
    read_pe_delay_imports_from_memory_with_diagnostics(memory, base).map(|(imports, _)| imports)
}

/// [`read_pe_delay_imports_from_memory_typed`] with every descriptor left
/// out ([`ImportNote::DelayDescriptorSkipped`]) as a `Degraded` `PE0122`
/// entry — what [`read_pe_delay_imports_with_diagnostics`] says of the file
/// (task R38.2). A memory has no zeroed tail, so there is no `PE0016` here
/// (see the door above).
pub fn read_pe_delay_imports_from_memory_with_diagnostics(
    memory: &dyn MemoryTrait,
    base: u64,
) -> std::result::Result<(Vec<PeImport>, Diagnostics), PeImportsError> {
    let module = MappedModule::new(memory, base).map_err(headers)?;
    let walk = delay_imports_of(&module)?;
    Ok((
        walk.imports,
        imports_diagnostics(&walk.notes, Diagnostics::new()),
    ))
}

// ===========================================================================
// The core: one walk, two backings (task R2)
// ===========================================================================

/// Which backing the walk reads — it decides one rule only: where the names
/// of a descriptor with no lookup table come from.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Backing {
    /// The file's mapped image: `FirstThunk` still holds hint/name RVAs —
    /// unless the descriptor says it was bound, which is refused
    /// ([`PeImportsError::BoundWithoutLookupTable`]).
    File,
    /// A loaded module: `FirstThunk` holds what the loader bound.
    Memory,
}

impl Backing {
    /// The backing a [`PeImage`] is: memory when its bytes came out of a
    /// process — read back by [`PeImage::from_mapped_memory`]
    /// ([`ImageSource::Mapped`]) or taken from a dump by the consumer
    /// ([`ImageSource::Dump`]) — and the file otherwise (R2 fix round 1,
    /// I1: the symbolizer, the function map and type recovery all hand
    /// [`read_pe_imports`] an image read back from memory, whose
    /// `FirstThunk` the loader has bound).
    fn of(image: &PeImage) -> Self {
        if matches!(image.source(), ImageSource::Mapped | ImageSource::Dump) {
            Backing::Memory
        } else {
            Backing::File
        }
    }
}

/// The bytes of a library name a [`PeImportsError::NameBytesAboveCeiling`]
/// shows.
const REFUSAL_NAME_PREFIX: usize = 64;

/// A library name as the name-bytes ceiling names it: where it is and how
/// long, as read (task IMPNAME).
#[derive(Clone, Copy)]
struct Library {
    rva: u32,
    length: usize,
}

/// `sizeof(IMAGE_IMPORT_DESCRIPTOR)`.
const IMPORT_DESCRIPTOR_SIZE: u32 = 20;
/// `sizeof(IMAGE_DELAYLOAD_DESCRIPTOR)`.
const DELAY_DESCRIPTOR_SIZE: u32 = 32;
/// The page a string read is clipped to, so a string that ends just before
/// a page the backing does not hold is read and one that runs into it is
/// refused naming the read.
const STRING_CHUNK: u32 = 0x1000;
/// The first read of a string: most import names are shorter, so a string
/// costs one small read rather than the rest of its page (fix round 1, M5).
const STRING_FIRST_CHUNK: u32 = 64;

type Walk<T> = std::result::Result<T, PeImportsError>;

/// What a thing being read is called in an error — built only when there is
/// an error (or a read from a zeroed tail) to name it in (fix round 1, M5).
type What<'w> = &'w dyn Fn() -> String;

/// What an import walk produced: the imports, the descriptors it said
/// something about (what memory could not name, where the chain ended, a
/// delay-load descriptor left out), and the reads answered in part with
/// zero fill.
pub(crate) struct ImportWalk {
    pub(crate) imports: Vec<PeImport>,
    pub(crate) notes: Vec<ImportNote>,
    pub(crate) zero_filled: Vec<ZeroFilledRead>,
}

/// Bounds-checked reads by RVA over a [`ModuleSource`], every range checked
/// against `SizeOfImage` before it is read and every byte read through
/// [`read_rva`]: a byte the source does not hold is the
/// [`PeImportsError::Unreadable`] refusal, never zeros, and a read answered
/// in part with zero fill (`Unmapped`, `Truncated`) is recorded.
///
/// The walk reads thunk after thunk and string after string, most of them a
/// few bytes inside one piece the source lends. The reader keeps the last
/// such piece ([`Reader::held`]) and serves a read that lies wholly inside
/// it from there: those bytes are held, so [`read_rva`] would answer them
/// the same, and nothing past the read is looked at but what the source
/// lent with it (task ARCH-AUDIT-3b: without it the port cost the import
/// doors 8–19 %, measured).
struct Reader<'a, S: ?Sized, const COUNT: bool = false> {
    source: &'a S,
    who: std::borrow::Cow<'a, str>,
    size_of_image: u32,
    zero_filled: std::cell::RefCell<Vec<ZeroFilledRead>>,
    /// The last piece the source lent as held bytes, and its RVA.
    view: std::cell::Cell<Option<(u32, &'a [u8])>>,
    /// The count-only walk's one string page, reused by every string it
    /// reads (C1e2): a full walk keeps its page on the stack, and this
    /// stays empty.
    scratch: std::cell::RefCell<Vec<u8>>,
    /// The name bytes the imports and notes of the walk hold, as read from
    /// the image (the full walk keeps them, the count-only walk does not), held to
    /// [`MAX_IMPORT_NAME_BYTES`] (task IMPNAME, [`Reader::charge`]).
    copied: std::cell::Cell<usize>,
}

impl<'a, S: ModuleSource + ?Sized, const COUNT: bool> Reader<'a, S, COUNT> {
    fn new(source: &'a S) -> Self {
        Reader {
            source,
            who: source.who(),
            size_of_image: source.size_of_image(),
            zero_filled: std::cell::RefCell::new(Vec::new()),
            view: std::cell::Cell::new(None),
            scratch: std::cell::RefCell::new(if COUNT {
                vec![0; STRING_CHUNK as usize]
            } else {
                Vec::new()
            }),
            copied: std::cell::Cell::new(0),
        }
    }

    /// Count `bytes` more name bytes an import or a note of `library` holds
    /// in what the `which` walk answers, refusing the import or note that
    /// would take the walk past [`MAX_IMPORT_NAME_BYTES`] (task IMPNAME).
    /// Called before the import or note is kept. The count-only walk counts
    /// the same bytes at the same points, though it keeps no name, so that
    /// both walks give one verdict on every directory, refused with the
    /// same text.
    ///
    /// The refusal names the library by its RVA, its length and its first
    /// [`REFUSAL_NAME_PREFIX`] bytes, escaped ([`Reader::escaped_prefix`]),
    /// read again from the image: the same text from both walks, and never
    /// a 4,096-byte name of undecodable bytes.
    fn charge(&self, which: &str, library: Library, bytes: usize) -> Walk<()> {
        let copied = self.copied.get().saturating_add(bytes);
        if copied > MAX_IMPORT_NAME_BYTES {
            return Err(PeImportsError::NameBytesAboveCeiling {
                image: self.who.to_string(),
                which: which.to_string(),
                library: self.escaped_prefix(library),
                library_rva: library.rva,
                library_length: library.length,
                cap: MAX_IMPORT_NAME_BYTES,
            });
        }
        self.copied.set(copied);
        Ok(())
    }

    /// The first [`REFUSAL_NAME_PREFIX`] bytes of `library`'s name, each
    /// byte outside printable ASCII (and `\\`, `'`, `"`) escaped as
    /// [`u8::escape_ascii`] does, and `…` after them when the name is
    /// longer. Empty when the bytes cannot be read again.
    fn escaped_prefix(&self, library: Library) -> String {
        let mut bytes = [0u8; REFUSAL_NAME_PREFIX];
        let shown = library.length.min(REFUSAL_NAME_PREFIX);
        if library.rva == 0
            || self
                .read(&String::new, library.rva, &mut bytes[..shown])
                .is_err()
        {
            return String::new();
        }
        let mut text = bytes[..shown].escape_ascii().to_string();
        if library.length > shown {
            text.push('…');
        }
        text
    }

    fn inside(&self, what: What<'_>, rva: u32, size: u32) -> Walk<()> {
        if u64::from(rva) + u64::from(size) > u64::from(self.size_of_image) {
            return Err(PeImportsError::OutsideImage {
                image: self.who.to_string(),
                what: what(),
                rva,
                size,
                size_of_image: self.size_of_image,
            });
        }
        Ok(())
    }

    /// The `len` bytes at `rva` when they lie wholly inside one piece the
    /// source lends as held bytes: the kept piece, or the one
    /// [`ByteSource::chunk_at`](crate::byte_source::ByteSource::chunk_at)
    /// answers at `rva`, kept for the next read. `None` sends the read to
    /// [`read_rva`], which answers zero fill and holes.
    fn held(&self, rva: u32, len: usize) -> Option<&'a [u8]> {
        if let Some((from, view)) = self.view.get()
            && rva >= from
            && (rva - from) as usize + len <= view.len()
        {
            return Some(&view[(rva - from) as usize..][..len]);
        }
        let at = u64::from(rva);
        if at + len as u64 > self.source.byte_len() || self.source.base().checked_add(at).is_none()
        {
            return None;
        }
        let max = u64::from(self.size_of_image).saturating_sub(at);
        match self.source.chunk_at(at, max) {
            crate::byte_source::Chunk::Held(std::borrow::Cow::Borrowed(view))
                if view.len() >= len =>
            {
                self.view.set(Some((rva, view)));
                Some(&view[..len])
            }
            _ => None,
        }
    }

    fn read(&self, what: What<'_>, rva: u32, into: &mut [u8]) -> Walk<()> {
        let size = u32::try_from(into.len()).unwrap_or(u32::MAX);
        self.inside(what, rva, size)?;
        if let Some(bytes) = self.held(rva, into.len()) {
            into.copy_from_slice(bytes);
            return Ok(());
        }
        let read = read_rva(self.source, rva, into).map_err(|hole| PeImportsError::Unreadable {
            image: self.who.to_string(),
            what: what(),
            rva,
            reason: hole.reason,
        })?;
        if read.zero_filled && !COUNT {
            self.zero_filled.borrow_mut().push(ZeroFilledRead {
                what: what(),
                rva,
                size,
            });
        }
        Ok(())
    }

    fn thunk(&self, what: What<'_>, rva: u32, width: ThunkWidth) -> Walk<u64> {
        let mut bytes = [0u8; 8];
        self.read(what, rva, &mut bytes[..width.bytes()])?;
        Ok(u64::from_le_bytes(bytes))
    }

    /// A NUL-terminated string at `rva`, at most [`MAX_IMPORT_NAME_LENGTH`]
    /// bytes before the NUL: a first read of [`STRING_FIRST_CHUNK`] bytes,
    /// then the rest a page at a time.
    fn c_string(&self, what: What<'_>, rva: u32) -> Walk<(Vec<u8>, usize)> {
        self.inside(what, rva, 1)?;
        let mut bytes = Vec::new();
        let mut length = 0;
        let mut at = rva;
        let mut first = true;
        let mut reused = self.scratch.borrow_mut();
        loop {
            if at >= self.size_of_image {
                return Err(PeImportsError::StringUnterminated {
                    image: self.who.to_string(),
                    what: what(),
                    rva,
                    size_of_image: self.size_of_image,
                });
            }
            let page_end = (at / STRING_CHUNK + 1).saturating_mul(STRING_CHUNK);
            let mut chunk_end = page_end.min(self.size_of_image);
            if first {
                chunk_end = chunk_end.min(at.saturating_add(STRING_FIRST_CHUNK));
                first = false;
            }
            let mut page;
            let scratch: &mut [u8] = if COUNT {
                &mut reused
            } else {
                page = [0u8; STRING_CHUNK as usize];
                &mut page
            };
            let chunk = &mut scratch[..(chunk_end - at) as usize];
            self.read(what, at, chunk)?;
            let nul = chunk.iter().position(|&byte| byte == 0);
            let used = nul.unwrap_or(chunk.len());
            length += used;
            if !COUNT {
                bytes.extend_from_slice(&chunk[..used]);
            }
            if length > MAX_IMPORT_NAME_LENGTH {
                return Err(PeImportsError::NameTooLong {
                    image: self.who.to_string(),
                    what: what(),
                    rva,
                    cap: MAX_IMPORT_NAME_LENGTH,
                });
            }
            if nul.is_some() {
                return Ok((bytes, length));
            }
            at = chunk_end;
        }
    }

    /// `base + index * stride` as an RVA, refused as outside the image when
    /// it overflows 32 bits.
    fn element(&self, what: What<'_>, base: u32, index: u32, stride: u32) -> Walk<u32> {
        u64::from(index)
            .checked_mul(u64::from(stride))
            .and_then(|offset| u32::try_from(u64::from(base) + offset).ok())
            .ok_or_else(|| PeImportsError::OutsideImage {
                image: self.who.to_string(),
                what: what(),
                rva: base,
                size: index.saturating_mul(stride).saturating_add(stride),
                size_of_image: self.size_of_image,
            })
    }

    fn into_zero_filled(self) -> Vec<ZeroFilledRead> {
        self.zero_filled.into_inner()
    }
}

/// What one thunk names: an ordinal, or the name at a hint/name RVA; and
/// the bytes of the name read (none for an ordinal).
fn thunk_name<S: ModuleSource + ?Sized, const COUNT: bool>(
    reader: &Reader<'_, S, COUNT>,
    width: ThunkWidth,
    value: u64,
    library: &str,
    index: u32,
) -> Walk<(Option<ImportName>, usize)> {
    if value & width.ordinal_flag() != 0 {
        return Ok(((!COUNT).then_some(ImportName::Ordinal(value as u16)), 0));
    }
    let hint_name_rva = u32::try_from(value).map_err(|_| PeImportsError::ThunkNotAnRva {
        image: reader.who.to_string(),
        library: library.to_string(),
        index,
        value,
    })?;
    // The two-byte hint first, then the name after it.
    let what = || format!("the hint/name entry of import {index} of `{library}`");
    reader.inside(&what, hint_name_rva, 2)?;
    let name_rva = hint_name_rva + 2;
    let (name, length) = reader.c_string(&what, name_rva)?;
    if length == 0 {
        return Err(PeImportsError::EmptyImportName {
            image: reader.who.to_string(),
            library: library.to_string(),
            rva: hint_name_rva,
        });
    }
    let name = (!COUNT).then(|| ImportName::Named(String::from_utf8_lossy(&name).into_owned()));
    Ok((name, length))
}

/// The library a descriptor of the `which` chain names at `rva`, and the
/// bytes of it read; refused when the name RVA is zero (task
/// ARCH-AUDIT-3c, E3).
///
/// A name RVA of zero names no library. Read as one, it is the DOS header
/// (`MZ…`) — what this walk answered — while the rebuild of the delay-load
/// directory answered `""`. Neither is a module: a loader that followed the
/// RVA would look for a module named by the header's bytes, and the delay
/// helper (`delayhlp.cpp`) ends its own descriptor search at a zero name.
/// So it is [`PeImportsError::NoLibraryName`] — though since task R38.2 no
/// walk asks: both test the name RVA first and end the chain
/// ([`ImportNote::ChainEnded`]) or leave the descriptor out
/// ([`ImportNote::DelayDescriptorSkipped`]), as the host does.
///
/// An **empty** string at a non-zero RVA is still read as `""`, as both
/// walks read it: under `TruncatedFilePolicy::MapWhatIsThere` a library
/// name in the zeroed tail is that, and the walk answers it with the
/// `PE0016` taint rather than refusing the directory
/// (`pe_imports_memory_test::import_tables_read_from_a_zeroed_tail_are_named_pe0016`).
fn library_name<S: ModuleSource + ?Sized, const COUNT: bool>(
    reader: &Reader<'_, S, COUNT>,
    which: &str,
    descriptor: u32,
    rva: u32,
) -> Walk<(std::borrow::Cow<'static, str>, usize)> {
    if rva == 0 {
        return Err(PeImportsError::NoLibraryName {
            image: reader.who.to_string(),
            which: which.to_string(),
            descriptor,
        });
    }
    let (name, length) = reader.c_string(
        &|| format!("the library name of {which} descriptor {descriptor}"),
        rva,
    )?;
    let name = if COUNT {
        std::borrow::Cow::Borrowed("")
    } else {
        std::borrow::Cow::Owned(String::from_utf8_lossy(&name).into_owned())
    };
    Ok((name, length))
}

/// **The import core.** The descriptor chain at `directory_rva`, each
/// descriptor's names from its lookup table — or, with none, from
/// `FirstThunk` on a [`Backing::File`] whose descriptor is not bound, and
/// nowhere on a [`Backing::Memory`] (an [`ImportNote::NoNameTable`]
/// instead) — and each slot held to `iat_directory` when the image
/// declares one.
fn walk_imports<S: ModuleSource + ?Sized, const COUNT: bool>(
    source: &S,
    width: ThunkWidth,
    directory_rva: u32,
    iat_directory: Option<(u32, u32)>,
    backing: Backing,
    slot: &mut dyn FnMut(u32),
) -> Walk<ImportWalk> {
    let reader = Reader::<S, COUNT>::new(source);
    let stride = width.bytes() as u32;
    let mut imports = Vec::new();
    let mut notes = Vec::new();
    let mut slots_read = 0u32;
    let mut descriptor_count = 0usize;
    for descriptor in 0u32.. {
        let what = || format!("import descriptor {descriptor}");
        let at = reader.element(&what, directory_rva, descriptor, IMPORT_DESCRIPTOR_SIZE)?;
        let mut raw = [0u8; IMPORT_DESCRIPTOR_SIZE as usize];
        reader
            .read(&what, at, &mut raw)
            .map_err(|error| error.unterminated_chain("import", directory_rva))?;
        if raw.iter().all(|&byte| byte == 0) {
            break;
        }
        count_descriptor(&reader, &mut descriptor_count, "import")?;
        let field = |offset: usize| {
            u32::from_le_bytes([
                raw[offset],
                raw[offset + 1],
                raw[offset + 2],
                raw[offset + 3],
            ])
        };
        let original = field(0);
        let time_date_stamp = field(4);
        let library_rva = field(12);
        let first_thunk = field(16);
        if library_rva == 0 || first_thunk == 0 {
            // The loader's chain ends here (task R38.2, measured): it
            // tests both fields before it reads either, so neither is read
            // as a refusal. The name, when there is one, is said if it reads.
            let found = (library_rva != 0)
                .then(|| library_name(&reader, "import", descriptor, library_rva).ok())
                .flatten();
            let held = found.as_ref().map_or(0, |&(_, length)| length);
            let library = found.map(|(name, _)| name.into_owned());
            let named = Library {
                rva: library_rva,
                length: held,
            };
            reader.charge("import", named, held)?;
            if !COUNT {
                notes.push(ImportNote::ChainEnded {
                    descriptor: descriptor as usize,
                    library,
                    name_rva: library_rva,
                    first_thunk,
                });
            }
            break;
        }
        let (library, library_length) = library_name(&reader, "import", descriptor, library_rva)?;
        let named = Library {
            rva: library_rva,
            length: library_length,
        };

        if original == 0 && backing == Backing::Memory {
            // The loader wrote over the only table the names were in.
            let table = || format!("the import address table of `{library}`");
            let mut slots = 0u32;
            loop {
                let slot = reader.element(&table, first_thunk, slots, stride)?;
                let value = reader.thunk(&table, slot, width)?;
                if value == 0 {
                    break;
                }
                count_slot(&reader, slots_read, "import", &library)?;
                slots_read += 1;
                slots += 1;
            }
            if slots != 0 {
                reader.charge("import", named, library_length)?;
            }
            if slots != 0 && !COUNT {
                notes.push(ImportNote::NoNameTable {
                    library: library.into_owned(),
                    descriptor: descriptor as usize,
                    first_thunk,
                    slots,
                    slot_width: stride,
                });
            }
            continue;
        }
        if original == 0 && time_date_stamp != 0 {
            // The file says this descriptor was bound: its FirstThunk holds
            // addresses, and there is no other table the names are in.
            return Err(PeImportsError::BoundWithoutLookupTable {
                image: reader.who.to_string(),
                library: library.into_owned(),
                descriptor,
                time_date_stamp,
            });
        }

        let name_thunks_rva = if original != 0 { original } else { first_thunk };
        let table = || format!("the thunk table of `{library}`");
        for index in 0u32.. {
            let thunk_rva = reader.element(&table, name_thunks_rva, index, stride)?;
            let value = reader.thunk(&table, thunk_rva, width)?;
            if value == 0 {
                break;
            }
            count_slot(&reader, slots_read, "import", &library)?;
            slots_read += 1;
            let (name, name_length) = thunk_name(&reader, width, value, &library, index)?;

            let iat_rva = first_thunk
                .checked_add(index * stride)
                .filter(|&rva| {
                    u64::from(rva) + u64::from(stride) <= u64::from(reader.size_of_image)
                })
                .ok_or_else(|| PeImportsError::SlotOutsideImage {
                    image: reader.who.to_string(),
                    which: "import".to_string(),
                    library: library.to_string(),
                    index,
                    first_thunk,
                    width: stride,
                    size_of_image: reader.size_of_image,
                })?;
            if let Some((iat_directory_rva, iat_directory_size)) = iat_directory {
                let slot_end = u64::from(iat_rva) + u64::from(stride);
                let directory_end = u64::from(iat_directory_rva) + u64::from(iat_directory_size);
                if iat_rva < iat_directory_rva || slot_end > directory_end {
                    let import = PeImport {
                        library: library.to_string(),
                        name: name.unwrap_or(ImportName::Ordinal(0)),
                        iat_rva,
                    };
                    return Err(PeImportsError::SlotOutsideIatDirectory {
                        image: reader.who.to_string(),
                        library: library.into_owned(),
                        index,
                        name: import.name_in_file(),
                        iat_rva,
                        width: stride,
                        directory_rva: iat_directory_rva,
                        directory_end,
                    });
                }
            }
            reader.charge("import", named, library_length + name_length)?;
            if COUNT {
                slot(iat_rva);
            } else {
                imports.push(PeImport {
                    library: library.to_string(),
                    name: name.expect("full mode keeps names"),
                    iat_rva,
                });
            }
        }
    }
    Ok(ImportWalk {
        imports,
        notes,
        zero_filled: reader.into_zero_filled(),
    })
}

/// **The delay-load core.** The descriptor chain at `directory_rva`, each
/// descriptor's names from its own name table, each slot at
/// `ImportAddressTableRVA + index * width`; with the reads answered in part
/// with zero fill.
pub(crate) fn walk_delay_imports<S: ModuleSource + ?Sized>(
    source: &S,
    width: ThunkWidth,
    directory_rva: u32,
) -> Walk<ImportWalk> {
    walk_delay_mode::<S, false>(source, width, directory_rva, &mut |_| {})
}

fn walk_delay_mode<S: ModuleSource + ?Sized, const COUNT: bool>(
    source: &S,
    width: ThunkWidth,
    directory_rva: u32,
    visit: &mut dyn FnMut(u32),
) -> Walk<ImportWalk> {
    let reader = Reader::<S, COUNT>::new(source);
    let stride = width.bytes() as u32;
    let mut imports = Vec::new();
    let mut notes = Vec::new();
    let mut slots_read = 0u32;
    let mut descriptor_count = 0usize;
    for descriptor in 0u32.. {
        let what = || format!("delay-load descriptor {descriptor}");
        let at = reader.element(&what, directory_rva, descriptor, DELAY_DESCRIPTOR_SIZE)?;
        let mut raw = [0u8; DELAY_DESCRIPTOR_SIZE as usize];
        reader
            .read(&what, at, &mut raw)
            .map_err(|error| error.unterminated_chain("delay-load", directory_rva))?;
        if raw.iter().all(|&byte| byte == 0) {
            break;
        }
        count_descriptor(&reader, &mut descriptor_count, "delay-load")?;
        let field = |offset: usize| {
            u32::from_le_bytes([
                raw[offset],
                raw[offset + 1],
                raw[offset + 2],
                raw[offset + 3],
            ])
        };
        let attributes = field(0);
        let name_rva = field(4);
        let iat_rva = field(12);
        if name_rva == 0 || iat_rva == 0 {
            // No slot of it resolves, and each other descriptor resolves on
            // its own (task R38.2, measured): left out, said, and the chain
            // read on. Tested before the attributes (fix round 1, review
            // M7, measured at both widths): a nameless descriptor without
            // the `RVA_BASED` bit is resolved around the same way, so it
            // does not refuse the directory.
            // A VA-based descriptor's name field is a VA (review of fix
            // round 1, N8): not read as an RVA.
            let rva_based = attributes & pe::IMAGE_DELAYLOAD_RVA_BASED != 0;
            let found = (name_rva != 0 && rva_based)
                .then(|| library_name(&reader, "delay-load", descriptor, name_rva).ok())
                .flatten();
            let held = found.as_ref().map_or(0, |&(_, length)| length);
            let library = found.map(|(name, _)| name.into_owned());
            let named = Library {
                rva: name_rva,
                length: held,
            };
            reader.charge("delay-load", named, held)?;
            if !COUNT {
                notes.push(ImportNote::DelayDescriptorSkipped {
                    descriptor: descriptor as usize,
                    library,
                    name_rva,
                    iat_rva,
                    attributes,
                });
            }
            continue;
        }
        if attributes & pe::IMAGE_DELAYLOAD_RVA_BASED == 0 {
            return Err(PeImportsError::DelayNotRvaBased {
                image: reader.who.to_string(),
                attributes,
            });
        }
        let (library, library_length) = library_name(&reader, "delay-load", descriptor, name_rva)?;
        let named = Library {
            rva: name_rva,
            length: library_length,
        };
        let name_thunks_rva = field(16);
        if name_thunks_rva == 0 {
            return Err(PeImportsError::DelayDescriptorIncomplete {
                image: reader.who.to_string(),
                library: library.into_owned(),
                iat_rva,
                name_table_rva: name_thunks_rva,
            });
        }

        let table = || format!("the delay-load name table of `{library}`");
        for index in 0u32.. {
            let thunk_rva = reader.element(&table, name_thunks_rva, index, stride)?;
            let value = reader.thunk(&table, thunk_rva, width)?;
            if value == 0 {
                break;
            }
            count_slot(&reader, slots_read, "delay-load", &library)?;
            slots_read += 1;
            let (name, name_length) = thunk_name(&reader, width, value, &library, index)?;
            let slot = iat_rva
                .checked_add(index * stride)
                .filter(|&rva| {
                    u64::from(rva) + u64::from(stride) <= u64::from(reader.size_of_image)
                })
                .ok_or_else(|| PeImportsError::SlotOutsideImage {
                    image: reader.who.to_string(),
                    which: "delay-load".to_string(),
                    library: library.to_string(),
                    index,
                    first_thunk: iat_rva,
                    width: stride,
                    size_of_image: reader.size_of_image,
                })?;
            reader.charge("delay-load", named, library_length + name_length)?;
            if COUNT {
                visit(slot);
            } else {
                imports.push(PeImport {
                    library: library.to_string(),
                    name: name.expect("full mode keeps names"),
                    iat_rva: slot,
                });
            }
        }
    }
    Ok(ImportWalk {
        imports,
        notes,
        zero_filled: reader.into_zero_filled(),
    })
}

/// Count one more descriptor of a chain, refusing the one past
/// [`MAX_IMPORT_DESCRIPTORS`] by name — wave 6 task 11 (GW-1). The chain is
/// NUL-terminated inside the image, so without the bound a chain that never
/// ends is walked to the end of a gigabyte image before anything is said.
fn count_descriptor<S: ModuleSource + ?Sized, const COUNT: bool>(
    reader: &Reader<'_, S, COUNT>,
    count: &mut usize,
    which: &str,
) -> Walk<()> {
    if *count == MAX_IMPORT_DESCRIPTORS {
        return Err(PeImportsError::TooManyDescriptors {
            image: reader.who.to_string(),
            which: which.to_string(),
            cap: MAX_IMPORT_DESCRIPTORS,
        });
    }
    *count += 1;
    Ok(())
}

/// Refuse the slot that would be number [`MAX_IAT_SLOTS`] + 1 of the whole
/// directory — wave 6 task 11 (GW-1). The ceiling is on the directory's
/// slots, not one descriptor's: it is what bounds the walk, and a
/// per-descriptor bound would let [`MAX_IMPORT_DESCRIPTORS`] descriptors
/// each read a thunk list of that length. Since task R2 it counts the slots
/// of a descriptor the memory reader could only count, not name, too.
fn count_slot<S: ModuleSource + ?Sized, const COUNT: bool>(
    reader: &Reader<'_, S, COUNT>,
    read: u32,
    which: &str,
    library: &str,
) -> Walk<()> {
    if read >= MAX_IAT_SLOTS {
        return Err(PeImportsError::TooManySlots {
            image: reader.who.to_string(),
            which: which.to_string(),
            library: library.to_string(),
            cap: MAX_IAT_SLOTS,
        });
    }
    Ok(())
}

// ===========================================================================
// The refusal, and the note
// ===========================================================================

/// Why an import or delay-load directory was refused — one variant per
/// refusal the core makes (task R2; the shape is
/// [`crate::pe_exports::PeExportsError`]'s). `image` in every variant is how
/// the reader names what it read: `this image` for a [`PeImage`], `the
/// module mapped at 0x…` for guest memory.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PeImportsError {
    /// The headers of a module in guest memory could not be read as a PE's,
    /// or a directory slot could not be read — [`mapped_headers`](crate::pe_image::mapped_headers)'s
    /// sentence.
    Headers {
        /// The sentence.
        reason: String,
    },
    /// A structure or string lies (or would run) past `SizeOfImage`.
    OutsideImage {
        /// Which image.
        image: String,
        /// What was being read.
        what: String,
        /// Where it starts.
        rva: u32,
        /// How many bytes it needs.
        size: u32,
        /// `SizeOfImage`.
        size_of_image: u32,
    },
    /// The descriptor chain reaches `SizeOfImage` before its all-zero
    /// terminator.
    ChainUnterminated {
        /// Which image.
        image: String,
        /// `import` or `delay-load`.
        which: String,
        /// The directory's RVA.
        directory_rva: u32,
        /// `SizeOfImage`.
        size_of_image: u32,
    },
    /// The backing does not hold the bytes — a page a dump did not capture.
    Unreadable {
        /// Which image.
        image: String,
        /// What was being read.
        what: String,
        /// Where the read started.
        rva: u32,
        /// The backing's own sentence.
        reason: String,
    },
    /// A library or hint/name string reaches `SizeOfImage` without a NUL.
    StringUnterminated {
        /// Which image.
        image: String,
        /// Which string.
        what: String,
        /// Where it starts.
        rva: u32,
        /// `SizeOfImage`.
        size_of_image: u32,
    },
    /// A library or import name longer than [`MAX_IMPORT_NAME_LENGTH`].
    NameTooLong {
        /// Which image.
        image: String,
        /// Which string.
        what: String,
        /// Where it starts.
        rva: u32,
        /// [`MAX_IMPORT_NAME_LENGTH`].
        cap: usize,
    },
    /// A hint/name entry whose name is empty.
    EmptyImportName {
        /// Which image.
        image: String,
        /// The library it is imported from.
        library: String,
        /// The hint/name entry's RVA.
        rva: u32,
    },
    /// A named (not ordinal) thunk whose value does not fit a 32-bit RVA.
    ThunkNotAnRva {
        /// Which image.
        image: String,
        /// The library.
        library: String,
        /// The thunk's index in its table.
        index: u32,
        /// The thunk's value.
        value: u64,
    },
    /// An import descriptor the file says was bound (`TimeDateStamp != 0`)
    /// with no lookup table: its `FirstThunk` holds addresses, and no table
    /// holds the names (R2 fix round 1, M4).
    BoundWithoutLookupTable {
        /// Which image.
        image: String,
        /// The library it names.
        library: String,
        /// The descriptor's index in the chain.
        descriptor: u32,
        /// The descriptor's `TimeDateStamp`.
        time_date_stamp: u32,
    },
    /// An import descriptor with a null `FirstThunk`. **No reader produces
    /// it since task R38.2**: the import chain ends at such a descriptor
    /// ([`ImportNote::ChainEnded`]), as the Windows loader's does. Kept so
    /// a consumer's match still compiles; it goes at the next declared
    /// break.
    NullFirstThunk {
        /// Which image.
        image: String,
        /// The library it names.
        library: String,
    },
    /// An import's slot would lie past `SizeOfImage`.
    SlotOutsideImage {
        /// Which image.
        image: String,
        /// `import` or `delay-load`.
        which: String,
        /// The library.
        library: String,
        /// The import's index in its table.
        index: u32,
        /// The table's `FirstThunk` (or delay `ImportAddressTableRVA`).
        first_thunk: u32,
        /// The slot width.
        width: u32,
        /// `SizeOfImage`.
        size_of_image: u32,
    },
    /// An import's slot lies outside the `IMAGE_DIRECTORY_ENTRY_IAT` range.
    SlotOutsideIatDirectory {
        /// Which image.
        image: String,
        /// The library.
        library: String,
        /// The import's index in its table.
        index: u32,
        /// The import as the file names it: its name, or `"LIBRARY#42"`.
        name: String,
        /// The slot's RVA.
        iat_rva: u32,
        /// The slot width.
        width: u32,
        /// The directory's RVA.
        directory_rva: u32,
        /// The directory's end.
        directory_end: u64,
    },
    /// More descriptors than [`MAX_IMPORT_DESCRIPTORS`].
    TooManyDescriptors {
        /// Which image.
        image: String,
        /// `import` or `delay-load`.
        which: String,
        /// [`MAX_IMPORT_DESCRIPTORS`].
        cap: usize,
    },
    /// More slots than [`MAX_IAT_SLOTS`] in one directory.
    TooManySlots {
        /// Which image.
        image: String,
        /// `import` or `delay-load`.
        which: String,
        /// The library the next slot belongs to.
        library: String,
        /// [`MAX_IAT_SLOTS`].
        cap: u32,
    },
    /// A delay-load descriptor without `IMAGE_DELAYLOAD_RVA_BASED` that names
    /// a library and has an IAT. (One with no name or no IAT is left out
    /// first, whatever its attributes: [`ImportNote::DelayDescriptorSkipped`],
    /// task R38 fix round 1, review M7.)
    DelayNotRvaBased {
        /// Which image.
        image: String,
        /// The descriptor's `Attributes`.
        attributes: u32,
    },
    /// A delay-load descriptor with no name table. (One with no IAT is
    /// left out since task R38.2, [`ImportNote::DelayDescriptorSkipped`];
    /// one with no name table was not measured against the host and is
    /// still refused.)
    DelayDescriptorIncomplete {
        /// Which image.
        image: String,
        /// The library it names.
        library: String,
        /// `ImportAddressTableRVA`.
        iat_rva: u32,
        /// `ImportNameTableRVA`.
        name_table_rva: u32,
    },
    /// A descriptor (not the terminator) whose name RVA is zero, so it
    /// names no library (task ARCH-AUDIT-3c, E3). **No reader produces it
    /// since task R38.2**: the import chain ends at such a descriptor
    /// ([`ImportNote::ChainEnded`]) and a delay-load one is left out
    /// ([`ImportNote::DelayDescriptorSkipped`]), as the host does. Kept so a
    /// consumer's match still compiles; it goes at the next declared break.
    NoLibraryName {
        /// Which image.
        image: String,
        /// `import` or `delay-load`.
        which: String,
        /// The descriptor's index in the chain.
        descriptor: u32,
    },
    /// More than [`MAX_IMPORT_NAME_BYTES`] bytes of names copied by one
    /// walk, each import's own and its library's counted once per import
    /// or note that holds them (task IMPNAME). Declared after every
    /// earlier variant, so no variant before it changed its place.
    NameBytesAboveCeiling {
        /// Which image.
        image: String,
        /// `import` or `delay-load`.
        which: String,
        /// The first 64 bytes of the library name of the import (or note)
        /// that would have passed it, escaped as [`u8::escape_ascii`] does,
        /// `…` after them when the name is longer; empty when they could
        /// not be read again.
        library: String,
        /// Where that library name is.
        library_rva: u32,
        /// Its length in bytes, as read.
        library_length: usize,
        /// [`MAX_IMPORT_NAME_BYTES`].
        cap: usize,
    },
}

impl PeImportsError {
    /// A descriptor read that fell off the image is the chain's missing
    /// terminator, and is said as that.
    fn unterminated_chain(self, which: &str, directory_rva: u32) -> Self {
        match self {
            PeImportsError::OutsideImage {
                image,
                size_of_image,
                ..
            } => PeImportsError::ChainUnterminated {
                image,
                which: which.to_string(),
                directory_rva,
                size_of_image,
            },
            other => other,
        }
    }
}

impl fmt::Display for PeImportsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PeImportsError::Headers { reason } => f.write_str(reason),
            PeImportsError::OutsideImage {
                image,
                what,
                rva,
                size,
                size_of_image,
            } => write!(
                f,
                "{what} of {image} at RVA {rva:#x} ({size:#x} bytes) does not lie inside the image's SizeOfImage {size_of_image:#x}"
            ),
            PeImportsError::ChainUnterminated {
                image,
                which,
                directory_rva,
                size_of_image,
            } => write!(
                f,
                "the {which} descriptor chain of {image} at RVA {directory_rva:#x} reaches the image's SizeOfImage {size_of_image:#x} without its null terminator. The descriptors are a null-terminated array, so nothing after the bad one can be trusted either"
            ),
            PeImportsError::Unreadable {
                image,
                what,
                rva,
                reason,
            } => write!(f, "reading {what} of {image} at RVA {rva:#x}: {reason}"),
            PeImportsError::StringUnterminated {
                image,
                what,
                rva,
                size_of_image,
            } => write!(
                f,
                "{what} of {image} at RVA {rva:#x} runs past the image's SizeOfImage {size_of_image:#x} without a terminating NUL"
            ),
            PeImportsError::NameTooLong {
                image,
                what,
                rva,
                cap,
            } => write!(
                f,
                "{what} of {image} at RVA {rva:#x} is longer than the {cap} bytes this reader will read (limits::MAX_IMPORT_NAME_LENGTH)"
            ),
            PeImportsError::EmptyImportName {
                image,
                library,
                rva,
            } => write!(
                f,
                "an import of `{library}` in {image} names its hint/name entry at RVA {rva:#x}, whose name is empty"
            ),
            PeImportsError::NoLibraryName {
                image,
                which,
                descriptor,
            } => write!(
                f,
                "{which} descriptor {descriptor} of {image} names no library: its name RVA is zero, which would read the DOS header as a module name. It is refused rather than read as one"
            ),
            PeImportsError::ThunkNotAnRva {
                image,
                library,
                index,
                value,
            } => write!(
                f,
                "import {index} of `{library}` in {image} is a thunk of {value:#x}, which is neither an ordinal nor a 32-bit hint/name RVA"
            ),
            PeImportsError::BoundWithoutLookupTable {
                image,
                library,
                descriptor,
                time_date_stamp,
            } => write!(
                f,
                "import descriptor {descriptor} (`{library}`) of {image} declares TimeDateStamp {time_date_stamp:#x}, so the file says it was bound: its FirstThunk holds addresses, not hint/name RVAs, and with no OriginalFirstThunk there is no table the names are in. It is refused rather than read as names"
            ),
            PeImportsError::NullFirstThunk { image, library } => write!(
                f,
                "the import descriptor for `{library}` in {image} has a null FirstThunk, so it names no import address table for the loader to write. An image with imports it does not say where to put is refused rather than half-bound"
            ),
            PeImportsError::SlotOutsideImage {
                image,
                which,
                library,
                index,
                first_thunk,
                width,
                size_of_image,
            } => write!(
                f,
                "{which} import {index} of `{library}` in {image} would be written at RVA {first_thunk:#x} + {index} * {width}, outside the image's SizeOfImage {size_of_image:#x}. The descriptor and the section table disagree about how big the image is"
            ),
            PeImportsError::SlotOutsideIatDirectory {
                image,
                library,
                index,
                name,
                iat_rva,
                width,
                directory_rva,
                directory_end,
            } => write!(
                f,
                "import {index} of `{library}` (`{name}`) in {image} owns the import address table slot at RVA {iat_rva:#x}, {width} bytes wide, which lies outside the IMAGE_DIRECTORY_ENTRY_IAT range {directory_rva:#x}..{directory_end:#x} the image declares. The descriptor's FirstThunk points somewhere the linker never meant the loader to write, so the import table is corrupt or patched and binding it would store a trampoline address there"
            ),
            PeImportsError::TooManyDescriptors { image, which, cap } => write!(
                f,
                "the {which} descriptor chain of {image} holds more than MAX_IMPORT_DESCRIPTORS ({cap}) descriptors before its null terminator; it is refused rather than walked further"
            ),
            PeImportsError::TooManySlots {
                image,
                which,
                library,
                cap,
            } => write!(
                f,
                "the {which} directory of {image} declares more than MAX_IAT_SLOTS ({cap}) import address table slots (the next is one of `{library}`); it is refused rather than read further"
            ),
            PeImportsError::NameBytesAboveCeiling {
                image,
                which,
                library,
                library_rva,
                library_length,
                cap,
            } => write!(
                f,
                "the {which} directory of {image} names more than MAX_IMPORT_NAME_BYTES ({cap}) bytes of import and library names, each counted once per import or note that holds it (the next is one of the library named at RVA {library_rva:#x}, {library_length} bytes, `{library}`); it is refused rather than copied further"
            ),
            PeImportsError::DelayNotRvaBased { image, attributes } => write!(
                f,
                "a delay-load descriptor of {image} is not RVA-based (attributes {attributes:#x}). The VA-based layout from early Visual C++ is not supported; only IMAGE_DELAYLOAD_RVA_BASED tables are read"
            ),
            PeImportsError::DelayDescriptorIncomplete {
                image,
                library,
                iat_rva,
                name_table_rva,
            } => write!(
                f,
                "the delay-load descriptor for `{library}` in {image} is missing its IAT ({iat_rva:#x}) or name table ({name_table_rva:#x})"
            ),
        }
    }
}

impl std::error::Error for PeImportsError {}

/// What the memory reader could not name, said (task R2).
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ImportNote {
    /// An import descriptor with no lookup table (`OriginalFirstThunk == 0`)
    /// read out of guest memory: its `FirstThunk` table holds what the
    /// loader bound, so its `slots` imports are not in the list. The
    /// [`iat_range`](ImportNote::iat_range) is what
    /// [`crate::pe_imports_rebuild::rebuild_imports_from_memory`] resolves
    /// by address.
    NoNameTable {
        /// The library as the descriptor spells it.
        library: String,
        /// The descriptor's index in the chain.
        descriptor: usize,
        /// The descriptor's `FirstThunk`.
        first_thunk: u32,
        /// Non-zero slots before the table's terminator.
        slots: u32,
        /// Bytes per slot: 4 or 8.
        slot_width: u32,
    },
    /// The import chain ended at a descriptor that is not its all-zero
    /// terminator but names no library (`Name == 0`) or has no import
    /// address table (`FirstThunk == 0`), or both (task R38.2). The Windows
    /// loader ends the chain there — measured by
    /// `rdex/tests/import_terminator_host_oracle.rs` on PE32+ and PE32 images
    /// (ntdll 10.0.26200; PE32 in a WoW64 process, task R38 fix round 1): it binds the
    /// descriptors before it, and neither binds nor loads the library of any
    /// after it — so the walk ends there too, and the list is the loader's.
    /// The descriptor and every one after it are what the file declared and
    /// the list does not hold. Before R38 the whole directory was refused
    /// (`PeImportsError::NoLibraryName`, `PeImportsError::NullFirstThunk`).
    #[non_exhaustive]
    ChainEnded {
        /// The descriptor's index in the chain.
        descriptor: usize,
        /// The library it names, when `Name` is not zero and its string
        /// reads; `None` otherwise (the loader reads neither).
        library: Option<String>,
        /// The descriptor's `Name` RVA.
        name_rva: u32,
        /// The descriptor's `FirstThunk`.
        first_thunk: u32,
    },
    /// A delay-load descriptor that is not the all-zero terminator but names
    /// no library (`DllNameRVA == 0`) or has no import address table
    /// (`ImportAddressTableRVA == 0`), or both, left out of the list (task
    /// R38.2). Each delay-load slot is resolved through its own descriptor
    /// when it is first called (`ResolveDelayLoadedAPI`, which MSVC's
    /// `__delayLoadHelper2` calls), so the descriptors after this one still
    /// resolve and are listed; this one's slots do not (with no name, the
    /// resolver is handed the image's DOS header as one). A walk of the chain
    /// by library name (`ResolveDelayLoadsFromDll`, MSVC's
    /// `__HrLoadAllImportsForDll`) stops at a descriptor with no name. Both
    /// measured by `rdex/tests/import_terminator_host_oracle.rs` on PE32+ and
    /// PE32 images (ntdll 10.0.26200). A nameless descriptor is left out
    /// whatever its `Attributes` (one without `RVA_BASED` measured the same,
    /// review M7; one with a name, no IAT and no `RVA_BASED` was measured
    /// the same as one with the bit, the walk by name passing over it), although
    /// the walk by name stops at a nameless one; one with a name
    /// and an IAT and no `RVA_BASED` still refuses the directory
    /// ([`PeImportsError::DelayNotRvaBased`]).
    #[non_exhaustive]
    DelayDescriptorSkipped {
        /// The descriptor's index in the chain.
        descriptor: usize,
        /// The library it names, when `DllNameRVA` is not zero and its
        /// string reads; `None` otherwise.
        library: Option<String>,
        /// The descriptor's `DllNameRVA`.
        name_rva: u32,
        /// The descriptor's `ImportAddressTableRVA`.
        iat_rva: u32,
        /// The descriptor's `Attributes`. Without `IMAGE_DELAYLOAD_RVA_BASED`
        /// (the VA-based layout of early Visual C++) `name_rva` holds a VA, and
        /// is not read (review of fix round 1, N8).
        attributes: u32,
    },
}

impl ImportNote {
    /// `(rva, size)` of the slots the note is about — the range argument of
    /// [`crate::pe_imports_rebuild::rebuild_imports_from_memory`]; `None`
    /// for a note about a descriptor with no slots to rebuild.
    pub fn iat_range(&self) -> Option<(u32, u32)> {
        match self {
            ImportNote::NoNameTable {
                first_thunk,
                slots,
                slot_width,
                ..
            } => Some((*first_thunk, slots.saturating_mul(*slot_width))),
            ImportNote::ChainEnded { .. } | ImportNote::DelayDescriptorSkipped { .. } => None,
        }
    }
}

impl From<&ImportNote> for Refusal {
    /// The note as a `Degraded` entry: `PE0120` for a descriptor whose
    /// names the loader overwrote, `PE0121` for the chain ended at a
    /// descriptor, `PE0122` for a delay-load descriptor left out.
    fn from(note: &ImportNote) -> Self {
        match note {
            ImportNote::NoNameTable {
                library,
                descriptor,
                ..
            } => Refusal::degraded(
                format!("import descriptor {descriptor} (`{library}`)"),
                note.to_string(),
                diagnostics::IMPORT_DESCRIPTOR_UNNAMED,
            ),
            ImportNote::ChainEnded { descriptor, .. } => Refusal::degraded(
                format!("import descriptor {descriptor}"),
                note.to_string(),
                diagnostics::IMPORT_CHAIN_ENDED,
            ),
            ImportNote::DelayDescriptorSkipped { descriptor, .. } => Refusal::degraded(
                format!("delay-load descriptor {descriptor}"),
                note.to_string(),
                diagnostics::DELAY_DESCRIPTOR_SKIPPED,
            ),
        }
    }
}

/// What a skipped or ending descriptor says of its library, for a person:
/// "names `` `name` ``", "names no library" (a zero name RVA), or "has a
/// name at RVA … that does not read" (review M3: a name RVA that is not
/// zero is a name, read or not).
fn named(name_rva: u32, library: &Option<String>, va_based: bool) -> String {
    match library {
        Some(library) => format!("names `{library}`"),
        None if name_rva == 0 => "names no library".to_string(),
        None if va_based => format!(
            "has a name at VA {name_rva:#x}, not read (a VA-based descriptor, the layout of early Visual C++)"
        ),
        None => format!("has a name at RVA {name_rva:#x} that does not read"),
    }
}

impl fmt::Display for ImportNote {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ImportNote::NoNameTable {
                library,
                descriptor,
                first_thunk,
                slots,
                slot_width,
            } => write!(
                f,
                "import descriptor {descriptor} (`{library}`) has no OriginalFirstThunk, and in memory its FirstThunk table at RVA {first_thunk:#x} holds the {slots} addresses the loader bound, not names: those imports are not listed. rebuild_imports_from_memory over ({first_thunk:#x}, {:#x}) resolves them by address through the loaded modules' exports",
                slots.saturating_mul(*slot_width)
            ),
            ImportNote::ChainEnded {
                descriptor,
                library,
                name_rva,
                first_thunk,
            } => write!(
                f,
                "import descriptor {descriptor} {} (Name {name_rva:#x}, FirstThunk {first_thunk:#x}) and is not the all-zero terminator: the Windows loader ends the import chain there, binding the descriptors before it and none from it on, so the list ends there too. Descriptor {descriptor} and any after it are declared by the file and not listed",
                named(*name_rva, library, false)
            ),
            ImportNote::DelayDescriptorSkipped {
                descriptor,
                library,
                name_rva,
                iat_rva,
                attributes,
            } => write!(
                f,
                "delay-load descriptor {descriptor} {} ({} {name_rva:#x}, ImportAddressTableRVA {iat_rva:#x}): no slot of it resolves, so it is not listed; the descriptors after it are, as each resolves through its own descriptor when called. A walk of the chain by library name (ResolveDelayLoadsFromDll, __HrLoadAllImportsForDll) stops at a descriptor that names no library",
                named(
                    *name_rva,
                    library,
                    *attributes & pe::IMAGE_DELAYLOAD_RVA_BASED == 0
                ),
                if *attributes & pe::IMAGE_DELAYLOAD_RVA_BASED == 0 {
                    "DllNameVA"
                } else {
                    "DllNameRVA"
                }
            ),
        }
    }
}

/// The `(rva, size)` of `IMAGE_DIRECTORY_ENTRY_IAT` — the linker's own
/// statement of where the import address table is, the range
/// [`read_pe_imports`] holds every slot to — or `None` when the image
/// declares none (either field zero).
///
/// Wave 6 task 7 (VectRE item 14): the range is what
/// [`crate::pe_imports_rebuild::rebuild_imports_from_memory`] rebuilds an
/// image's imports from once its descriptors are gone, so the check wave 4
/// made in private is exposed as the number it checks against. Nothing is
/// validated here beyond "both fields non-zero"; the rebuild refuses a range
/// outside the image by name.
pub fn iat_range(image: &PeImage) -> Option<(u32, u32)> {
    image
        .data_directory(pe::IMAGE_DIRECTORY_ENTRY_IAT)
        .filter(|&(rva, size)| rva != 0 && size != 0)
}

/// [`iat_range`] for a module mapped in guest memory at `base`: the same
/// directory slot read through [`crate::pe_image::mapped_data_directory`].
/// `Ok(None)` when the module declares none; an error when its headers
/// cannot be read as a PE's.
pub fn iat_range_from_memory(
    memory: &dyn remu64::memory::MemoryTrait,
    base: u64,
) -> Result<Option<(u32, u32)>> {
    Ok(
        crate::pe_image::mapped_data_directory(memory, base, pe::IMAGE_DIRECTORY_ENTRY_IAT)?
            .filter(|&(rva, size)| rva != 0 && size != 0),
    )
}

/// Includes FirstThunk even when the loader has destroyed its name table.
pub(crate) fn captured_iat_slots(
    memory: &dyn MemoryTrait,
    base: u64,
    width: ThunkWidth,
) -> Result<std::collections::BTreeSet<u64>> {
    use anyhow::Context;
    fn word(memory: &dyn MemoryTrait, va: u64, width: ThunkWidth) -> Result<u64> {
        let mut bytes = [0; 8];
        memory.read(va, &mut bytes[..width.bytes()])?;
        Ok(u64::from_le_bytes(bytes))
    }
    let headers = crate::pe_image::mapped_headers(memory, base)?;
    let mut slots = std::collections::BTreeSet::new();
    let mut visited = 0u32;
    for (directory, stride, field) in [(1, 20u64, 16u64), (13, 32, 12)] {
        let Some((rva, _)) = crate::pe_image::mapped_data_directory(memory, base, directory)?
        else {
            continue;
        };
        for descriptor in 0..MAX_IMPORT_DESCRIPTORS {
            let at = u64::from(rva) + descriptor as u64 * stride;
            if at + stride > u64::from(headers.size_of_image) {
                anyhow::bail!("import descriptor lies outside the image");
            }
            let mut bytes = [0; 32];
            memory.read(base + at, &mut bytes[..stride as usize])?;
            if bytes[..stride as usize].iter().all(|b| *b == 0) {
                break;
            }
            if descriptor + 1 == MAX_IMPORT_DESCRIPTORS {
                anyhow::bail!("import descriptor ceiling reached");
            }
            let first = u64::from(u32::from_le_bytes(
                bytes[field as usize..field as usize + 4].try_into()?,
            ));
            if first == 0 {
                continue;
            }
            let first = if directory == 13 && bytes[0] & 1 == 0 {
                first
                    .checked_sub(base)
                    .context("delay IAT VA precedes image")?
            } else {
                first
            };
            for k in 0..=MAX_IAT_SLOTS {
                let slot = first + k as u64 * width.bytes() as u64;
                if slot + width.bytes() as u64 > u64::from(headers.size_of_image) {
                    anyhow::bail!("IAT lies outside the image");
                }
                if word(memory, base + slot, width)? == 0 {
                    break;
                }
                if visited >= MAX_IAT_SLOTS {
                    anyhow::bail!("IAT slot ceiling reached");
                }
                visited += 1;
                slots.insert(base + slot);
            }
        }
    }
    Ok(slots)
}

/// The same import walks, retaining no names, notes or zero-fill descriptions.
/// The visitor sees only slots the full reader would return (not bound-only slots).
pub(crate) fn visit_import_slots(
    image: &PeImage,
    delay: bool,
    slot: &mut dyn FnMut(u32),
) -> Walk<()> {
    if delay {
        delay_imports_mode::<_, true>(image, slot)?;
    } else {
        imports_mode::<_, true>(image, Backing::of(image), slot)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The two widths, and the fact that the ordinal flag is not the same bit.
    /// A reader that used bit 63 on a 32-bit table would take every ordinal
    /// import for a name at RVA `0x8000_0000`-and-change.
    #[test]
    fn the_two_widths_disagree_about_the_ordinal_flag() {
        assert_eq!(ThunkWidth::Bits32.bytes(), 4);
        assert_eq!(ThunkWidth::Bits64.bytes(), 8);
        assert_eq!(ThunkWidth::Bits32.ordinal_flag(), 1 << 31);
        assert_eq!(ThunkWidth::Bits64.ordinal_flag(), 1 << 63);
    }

    /// X6's bullet, as a unit test: an address that does not fit in a PE32 slot
    /// is refused naming itself, never truncated.
    #[test]
    fn a_trampoline_above_four_gigabytes_is_refused_by_a_pe32_slot() {
        let trampoline = crate::winapi::DEFAULT_TRAMPOLINE_BASE;
        assert!(
            trampoline > u64::from(u32::MAX),
            "this test is only meaningful while the trampoline band is above 4 GiB"
        );

        let error = ThunkWidth::Bits32
            .encode(trampoline)
            .expect_err("an 8-byte address does not fit a 4-byte slot")
            .to_string();
        assert!(
            error.contains(&format!("{trampoline:#x}")),
            "the refusal must name the address, but said: {error}"
        );

        // And the same address at the width it belongs to is eight bytes, all
        // of them.
        assert_eq!(
            ThunkWidth::Bits64.encode(trampoline).unwrap(),
            trampoline.to_le_bytes().to_vec()
        );
    }

    /// An address that *does* fit a PE32 slot is stored in exactly four bytes.
    /// The point is the length: a store of eight would clobber the next import.
    #[test]
    fn a_pe32_slot_is_written_four_bytes_wide() {
        let bytes = ThunkWidth::Bits32.encode(0x0040_1234).unwrap();
        assert_eq!(bytes, 0x0040_1234u32.to_le_bytes().to_vec());
        assert_eq!(
            bytes.len(),
            4,
            "eight bytes here would overwrite the next import's slot"
        );
    }

    /// An ordinal import has no name in the file, so the key names the library
    /// and the ordinal rather than guessing.
    #[test]
    fn an_ordinal_import_is_keyed_by_library_and_ordinal() {
        let import = PeImport {
            library: "WS2_32.dll".to_string(),
            name: ImportName::Ordinal(115),
            iat_rva: 0x2000,
        };
        assert_eq!(import.trampoline_name(), "WSAStartup");

        let named = PeImport {
            library: "KERNEL32.dll".to_string(),
            name: ImportName::Named("GetLastError".to_string()),
            iat_rva: 0x2008,
        };
        assert_eq!(
            named.trampoline_name(),
            "GetLastError",
            "a named import is keyed by the API name alone, because that is what a shim is \
             registered under and what GetProcAddress is asked for"
        );
    }

    /// Review M3 (task R38 fix round 1): a descriptor whose name RVA is not
    /// zero but whose string does not read is not said to name no library.
    #[test]
    fn a_name_that_does_not_read_is_not_said_to_be_no_name() {
        let unread = ImportNote::ChainEnded {
            descriptor: 2,
            library: None,
            name_rva: 0x3040,
            first_thunk: 0,
        }
        .to_string();
        assert!(!unread.contains("no library"), "{unread}");
        assert!(
            unread.contains("a name at RVA 0x3040 that does not read"),
            "{unread}"
        );
        let unread = ImportNote::DelayDescriptorSkipped {
            descriptor: 1,
            library: None,
            name_rva: 0x3050,
            iat_rva: 0,
            attributes: 1,
        }
        .to_string();
        assert!(
            unread.contains("a name at RVA 0x3050 that does not read"),
            "{unread}"
        );
        let none = ImportNote::ChainEnded {
            descriptor: 2,
            library: None,
            name_rva: 0,
            first_thunk: 0x2000,
        }
        .to_string();
        assert!(none.contains("names no library"), "{none}");
        let named = ImportNote::DelayDescriptorSkipped {
            descriptor: 1,
            library: Some("b.dll".to_string()),
            name_rva: 0x3050,
            iat_rva: 0,
            attributes: 1,
        }
        .to_string();
        assert!(named.contains("names `b.dll`"), "{named}");
    }

    /// Task IMPNAME: past `MAX_IMPORT_NAME_BYTES` the refusal names the
    /// library by RVA, length and its first 64 bytes escaped, never the
    /// 4,096 bytes themselves (an undecodable byte is shown as `\xcc`, not
    /// as a replacement character); and the count-only walk refuses
    /// at the same import with the same text.
    #[test]
    fn the_name_bytes_refusal_names_the_library_bounded_and_escaped() {
        use crate::parsed_image::pe_fixture::*;
        // Ordinals of one library whose name is 4,096 bytes, the first
        // eight of them 0xCC: each import holds 4,096 bytes, so one past
        // the ceiling's count of them.
        let slots = (MAX_IMPORT_NAME_BYTES / MAX_IMPORT_NAME_LENGTH) as u32 + 1;
        let (mut section, iat) = bulk_import_section(RDATA_RVA, 1, slots, 4, |_, _| 0);
        let library_rva = RDATA_RVA + section.len() as u32;
        section.extend([0xcc; 8]);
        section.extend(std::iter::repeat_n(b'a', MAX_IMPORT_NAME_LENGTH - 8));
        section.push(0);
        write32(&mut section, 12, library_rva);
        let end = (RDATA_RVA + section.len() as u32).next_multiple_of(0x1000);
        let file = Fixture {
            size_of_image: end,
            ..Fixture::x86()
        }
        .section(Section::rdata(section))
        .directory(DIRECTORY_IMPORT, RDATA_RVA, 40)
        .directory(DIRECTORY_IAT, iat, (slots + 1) * 4)
        .build();
        let image = PeImage::load(&file).expect("the fixture loads");
        let full = read_pe_imports_typed(&image).expect_err("one import past the ceiling");
        let counted = visit_import_slots(&image, false, &mut |_| {})
            .expect_err("the count-only walk refuses at the same import");
        assert_eq!(full, counted);
        let PeImportsError::NameBytesAboveCeiling {
            library,
            library_rva: rva,
            library_length,
            ..
        } = &full
        else {
            panic!("not the name-bytes refusal: {full:?}");
        };
        assert_eq!(
            (*rva, *library_length),
            (library_rva, MAX_IMPORT_NAME_LENGTH)
        );
        assert_eq!(
            *library,
            format!("{}{}…", "\\xcc".repeat(8), "a".repeat(56))
        );
        let text = full.to_string();
        assert_eq!(
            text,
            format!(
                "the import directory of this image names more than MAX_IMPORT_NAME_BYTES ({MAX_IMPORT_NAME_BYTES}) bytes of import and library names, each counted once per import or note that holds it (the next is one of the library named at RVA {library_rva:#x}, 4096 bytes, `{library}`); it is refused rather than copied further"
            )
        );
        assert!(!text.contains('\u{fffd}'), "{text}");
        assert!(text.len() < 600, "{} bytes: {text}", text.len());
    }

    /// Task IMPNAME, the notes' half: delay-load descriptors left out (no
    /// IAT) still hold their library's name in a note, so one past the
    /// ceiling's count of 4,096-byte names is refused, with no slot read,
    /// by both walks alike.
    #[test]
    fn the_name_bytes_ceiling_counts_the_notes_in_both_walks() {
        use crate::parsed_image::pe_fixture::*;
        let descriptors = MAX_IMPORT_NAME_BYTES / MAX_IMPORT_NAME_LENGTH + 1;
        let name_rva = RDATA_RVA + 32 * (descriptors as u32 + 1);
        let mut section = Vec::new();
        for _ in 0..descriptors {
            let mut descriptor = [0u8; 32];
            descriptor[..4].copy_from_slice(&IMAGE_DELAYLOAD_RVA_BASED.to_le_bytes());
            descriptor[4..8].copy_from_slice(&name_rva.to_le_bytes());
            section.extend(descriptor);
        }
        section.extend([0u8; 32]);
        section.extend(std::iter::repeat_n(b'd', MAX_IMPORT_NAME_LENGTH));
        section.push(0);
        let end = (RDATA_RVA + section.len() as u32).next_multiple_of(0x1000);
        let file = Fixture {
            size_of_image: end,
            ..Fixture::x86()
        }
        .section(Section::rdata(section))
        .directory(DIRECTORY_DELAY_IMPORT, RDATA_RVA, 32)
        .build();
        let image = PeImage::load(&file).expect("the fixture loads");
        let full = read_pe_delay_imports_typed(&image).expect_err("one note past the ceiling");
        let counted = visit_import_slots(&image, true, &mut |_| {})
            .expect_err("the count-only walk refuses at the same note");
        assert_eq!(full, counted);
        assert!(
            matches!(
                &full,
                PeImportsError::NameBytesAboveCeiling { which, library_rva, .. }
                    if which == "delay-load" && *library_rva == name_rva
            ),
            "{full:?}"
        );
    }
}
