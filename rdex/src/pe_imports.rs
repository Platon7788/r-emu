//! Reading a mapped PE's import directory, and binding it to the emulated
//! Windows layer's `INT3` trampolines.
//!
//! # Why this is not part of the load
//!
//! [`PeImage`] maps and relocates; it does not bind. The reason is stated in its
//! own header and repeated here because it decides the shape of this module: an
//! import resolves to a *trampoline address*, and the trampoline region does not
//! exist until [`WindowsEnvironment::install`] has probed the guest address
//! space for somewhere to put it. So binding is
//! [`FunctionExecutor::bind_pe_imports`], run **after**
//! [`install_windows_environment`](FunctionExecutor::install_windows_environment),
//! and there is no ordering in which `PeProcess::open` could have done it.
//!
//! # Every import gets a trampoline, including the ones with no shim
//!
//! This is the load-bearing decision, and it is the one `winapi/loader.rs`
//! already argues for `LoadLibraryA` and `GetProcAddress`. An import this layer
//! does not implement is [`declare`](WindowsEnvironment::declare)d: it gets a
//! real, non-null, callable address with no handler behind it. The load
//! therefore succeeds, and the failure — when it comes — comes at the **call
//! site**, from [`WindowsEnvironment::on_interrupt`], naming the API.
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
//! [`reset_for_reuse`](FunctionExecutor::reset_for_reuse) resets the CoW overlay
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
//!   them into the IAT is optional via [`FunctionExecutor::bind_pe_delay_imports`]:
//!   real Windows fills those slots lazily through a helper that calls
//!   `LoadLibrary`/`GetProcAddress`, and that path still works here. Eager bind
//!   is for analysis hosts and images that expect every delay slot to be live
//!   before the first call.
//!
//! # The width, and X6
//!
//! [`ThunkWidth`] is where the genericity decision recorded on
//! [`PeProcess`](crate::PeProcess) actually lands. See that type.

use anyhow::{Context, Result, bail};
use object::LittleEndian as LE;
use object::pe;
use object::read::pe::{DelayLoadImportTable, ImageThunkData, ImportTable};
use remu64::memory::MemoryTrait as _;

use crate::executor::FunctionExecutor;
use crate::limits::{MAX_IAT_SLOTS, MAX_IMPORT_DESCRIPTORS};
use crate::pe_image::PeImage;
use crate::process_trait::ProcessArchitecture;
use crate::winapi::WindowsEnvironment;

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
///    `object`'s [`ImageThunkData`] implementations encode it;
/// 3. **how many bytes the store writes**, and therefore whether a given
///    trampoline address may be stored at all.
///
/// Point 3 is the one that fails loudly: [`ThunkWidth::encode`] refuses an
/// address that does not fit, naming it, rather than truncating. It used to be
/// the *only* defence, and it meant a PE32 image could not be bound at all,
/// because the trampoline band was above 4 GiB. Stage 6.2 built the 32-bit band
/// and X6 made [`PeProcess`](crate::PeProcess) report `X86`, so
/// [`WindowsEnvironment::from_process`] now places the trampolines at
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
    /// For an **ordinal** import there is no name in the file, so the key is
    /// `"LIBRARY#42"`. That is not a guess at what the API is called — it is a
    /// refusal to guess, spelled so that the eventual call-site failure names
    /// the library and the ordinal, which together are the only identification
    /// the image actually carries. Failing the *load* instead would refuse an
    /// image over an import the guest may never call; a null slot would send it
    /// down its error path. This is the same argument as the unimplemented case,
    /// one step further along.
    pub fn trampoline_name(&self) -> String {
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

/// What [`FunctionExecutor::bind_pe_imports`] did.
#[derive(Clone, Debug, Default)]
pub struct ImportBinding {
    entries: Vec<BoundImport>,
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
pub fn read_pe_imports(image: &PeImage) -> Result<Vec<PeImport>> {
    let Some(directory_rva) = image.data_directory_rva(pe::IMAGE_DIRECTORY_ENTRY_IMPORT) else {
        return Ok(Vec::new());
    };
    let width = ThunkWidth::of(image);
    let iat_directory = image.data_directory(pe::IMAGE_DIRECTORY_ENTRY_IAT);

    // The mapped image is RVA-indexed by construction, so it *is* the section
    // data with section address zero. That is why this works without a section
    // lookup: `PeImage` already did the scattering that `ImportTable` would
    // otherwise have to undo.
    let table = ImportTable::new(image.image(), 0, directory_rva);

    let mut descriptors = table.descriptors().map_err(|error| {
        anyhow::anyhow!(
            "this image's import directory at RVA {directory_rva:#x} could not be read: {error}"
        )
    })?;

    let mut imports = Vec::new();
    let mut descriptor_count = 0usize;
    while let Some(descriptor) = descriptors.next().map_err(|error| {
        anyhow::anyhow!(
            "this image's import descriptor chain is malformed: {error}. The descriptors are a \
             null-terminated array, so nothing after the bad one can be trusted either"
        )
    })? {
        count_descriptor(&mut descriptor_count, "import")?;
        let library_rva = descriptor.name.get(LE);
        let library = table
            .name(library_rva)
            .map(|bytes| String::from_utf8_lossy(bytes).into_owned())
            .map_err(|error| {
                anyhow::anyhow!(
                    "an import descriptor names its library at RVA {library_rva:#x}, which does \
                     not resolve to a string in this image: {error}"
                )
            })?;

        let first_thunk = descriptor.first_thunk.get(LE);
        let original = descriptor.original_first_thunk.get(LE);
        let name_thunks_rva = if original != 0 { original } else { first_thunk };
        if first_thunk == 0 {
            bail!(
                "the import descriptor for `{library}` has a null FirstThunk, so it names no \
                 import address table for the loader to write. An image with imports it does not \
                 say where to put is refused rather than half-bound"
            );
        }

        let mut thunks = table.thunks(name_thunks_rva).map_err(|error| {
            anyhow::anyhow!(
                "the thunk table for `{library}` at RVA {name_thunks_rva:#x} is outside this \
                 image: {error}"
            )
        })?;

        let mut index = 0u32;
        loop {
            let raw = match width {
                ThunkWidth::Bits64 => thunks.next::<pe::ImageNtHeaders64>().map(|thunk| {
                    thunk.map(|thunk| (thunk.is_ordinal(), thunk.ordinal(), thunk.address()))
                }),
                ThunkWidth::Bits32 => thunks.next::<pe::ImageNtHeaders32>().map(|thunk| {
                    thunk.map(|thunk| (thunk.is_ordinal(), thunk.ordinal(), thunk.address()))
                }),
            }
            .map_err(|error| {
                anyhow::anyhow!(
                    "the thunk table for `{library}` is not null-terminated inside this image: \
                     {error}"
                )
            })?;

            let Some((is_ordinal, ordinal, address)) = raw else {
                break;
            };
            count_slot(imports.len(), "import", &library)?;

            let name = if is_ordinal {
                ImportName::Ordinal(ordinal)
            } else {
                let (_hint, bytes) = table.hint_name(address).map_err(|error| {
                    anyhow::anyhow!(
                        "an import of `{library}` names its hint/name entry at RVA {address:#x}, \
                         which does not resolve inside this image: {error}"
                    )
                })?;
                ImportName::Named(String::from_utf8_lossy(bytes).into_owned())
            };

            let iat_rva = first_thunk
                .checked_add(index * width.bytes() as u32)
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "the import address table for `{library}` runs past the end of the \
                         address space from FirstThunk {first_thunk:#x}"
                    )
                })?;
            if u64::from(iat_rva) + width.bytes() as u64 > image.size_of_image() {
                bail!(
                    "import {index} of `{library}` would be written at RVA {iat_rva:#x}, outside \
                     this image's {:#x} bytes. The import descriptor and the section table \
                     disagree about how big the image is",
                    image.size_of_image()
                );
            }
            if let Some((iat_directory_rva, iat_directory_size)) = iat_directory {
                let slot_end = u64::from(iat_rva) + width.bytes() as u64;
                let directory_end = u64::from(iat_directory_rva) + u64::from(iat_directory_size);
                if iat_rva < iat_directory_rva || slot_end > directory_end {
                    let import = PeImport {
                        library: library.clone(),
                        name,
                        iat_rva,
                    };
                    bail!(
                        "import {index} of `{library}` (`{}`) owns the import address table slot at RVA {iat_rva:#x}, {} bytes wide, which lies outside the IMAGE_DIRECTORY_ENTRY_IAT range {iat_directory_rva:#x}..{directory_end:#x} the image declares. The descriptor's FirstThunk points somewhere the linker never meant the loader to write, so the import table is corrupt or patched and binding it would store a trampoline address there",
                        import.trampoline_name(),
                        width.bytes()
                    );
                }
            }

            imports.push(PeImport {
                library: library.clone(),
                name,
                iat_rva,
            });
            index += 1;
        }
    }

    Ok(imports)
}

/// Count one more descriptor of a chain, refusing the one past
/// [`MAX_IMPORT_DESCRIPTORS`] by name — wave 6 task 11 (GW-1). The chain is
/// NUL-terminated inside the image, so without the bound a chain that never
/// ends is walked to the end of a gigabyte image before anything is said.
fn count_descriptor(count: &mut usize, which: &str) -> Result<()> {
    if *count == MAX_IMPORT_DESCRIPTORS {
        bail!(
            "this image's {which} descriptor chain holds more than MAX_IMPORT_DESCRIPTORS ({MAX_IMPORT_DESCRIPTORS}) descriptors before its null terminator; it is refused rather than walked further"
        );
    }
    *count += 1;
    Ok(())
}

/// Refuse the import that would be slot number [`MAX_IAT_SLOTS`] + 1 of the
/// whole directory — wave 6 task 11 (GW-1). The ceiling is on the
/// directory's slots, not one descriptor's: it is what bounds the walk, and
/// a per-descriptor bound would let [`MAX_IMPORT_DESCRIPTORS`] descriptors
/// each read a thunk list of that length.
fn count_slot(read: usize, which: &str, library: &str) -> Result<()> {
    if read >= MAX_IAT_SLOTS as usize {
        bail!(
            "this image's {which} directory declares more than MAX_IAT_SLOTS ({MAX_IAT_SLOTS}) import address table slots (the next is one of `{library}`); it is refused rather than read further"
        );
    }
    Ok(())
}

/// Read the delay-load import directory into the same [`PeImport`] shape as
/// [`read_pe_imports`].
///
/// Only RVA-based delay-load tables (`IMAGE_DELAYLOAD_RVA_BASED`) are accepted.
/// The older VA-based layout from early Visual C++ is refused by name rather
/// than half-parsed. An image with no delay-load directory returns an empty
/// list.
pub fn read_pe_delay_imports(image: &PeImage) -> Result<Vec<PeImport>> {
    let Some(directory_rva) = image.data_directory_rva(pe::IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT)
    else {
        return Ok(Vec::new());
    };
    let width = ThunkWidth::of(image);
    let table = DelayLoadImportTable::new(image.image(), 0, directory_rva);

    let mut descriptors = table.descriptors().map_err(|error| {
        anyhow::anyhow!(
            "this image's delay-load import directory at RVA {directory_rva:#x} could not be \
             read: {error}"
        )
    })?;

    let mut imports = Vec::new();
    let mut descriptor_count = 0usize;
    while let Some(descriptor) = descriptors.next().map_err(|error| {
        anyhow::anyhow!(
            "this image's delay-load descriptor chain is malformed: {error}. The descriptors \
             are a null-terminated array, so nothing after the bad one can be trusted either"
        )
    })? {
        count_descriptor(&mut descriptor_count, "delay-load")?;
        let attributes = descriptor.attributes.get(LE);
        if attributes & pe::IMAGE_DELAYLOAD_RVA_BASED == 0 {
            bail!(
                "this image's delay-load descriptor is not RVA-based (attributes {attributes:#x}). \
                 The VA-based layout from early Visual C++ is not supported; only \
                 IMAGE_DELAYLOAD_RVA_BASED tables are read"
            );
        }

        let library_rva = descriptor.dll_name_rva.get(LE);
        let library = table
            .name(library_rva)
            .map(|bytes| String::from_utf8_lossy(bytes).into_owned())
            .map_err(|error| {
                anyhow::anyhow!(
                    "a delay-load descriptor names its library at RVA {library_rva:#x}, which \
                     does not resolve to a string in this image: {error}"
                )
            })?;

        let iat_rva = descriptor.import_address_table_rva.get(LE);
        let name_thunks_rva = descriptor.import_name_table_rva.get(LE);
        if iat_rva == 0 || name_thunks_rva == 0 {
            bail!(
                "the delay-load descriptor for `{library}` is missing its IAT ({iat_rva:#x}) or \
                 name table ({name_thunks_rva:#x})"
            );
        }

        let mut thunks = table.thunks(name_thunks_rva).map_err(|error| {
            anyhow::anyhow!(
                "the delay-load name table for `{library}` at RVA {name_thunks_rva:#x} is outside \
                 this image: {error}"
            )
        })?;

        let mut index = 0u32;
        loop {
            let raw = match width {
                ThunkWidth::Bits64 => thunks.next::<pe::ImageNtHeaders64>().map(|thunk| {
                    thunk.map(|thunk| (thunk.is_ordinal(), thunk.ordinal(), thunk.address()))
                }),
                ThunkWidth::Bits32 => thunks.next::<pe::ImageNtHeaders32>().map(|thunk| {
                    thunk.map(|thunk| (thunk.is_ordinal(), thunk.ordinal(), thunk.address()))
                }),
            }
            .map_err(|error| {
                anyhow::anyhow!(
                    "the delay-load name table for `{library}` is not null-terminated inside \
                     this image: {error}"
                )
            })?;

            let Some((is_ordinal, ordinal, address)) = raw else {
                break;
            };
            count_slot(imports.len(), "delay-load", &library)?;

            let name = if is_ordinal {
                ImportName::Ordinal(ordinal)
            } else {
                let (_hint, bytes) = table.hint_name(address).map_err(|error| {
                    anyhow::anyhow!(
                        "a delay-load import of `{library}` names its hint/name entry at RVA \
                         {address:#x}, which does not resolve inside this image: {error}"
                    )
                })?;
                ImportName::Named(String::from_utf8_lossy(bytes).into_owned())
            };

            let slot = iat_rva
                .checked_add(index * width.bytes() as u32)
                .ok_or_else(|| {
                    anyhow::anyhow!("delay-load IAT slot {index} for `{library}` overflows an RVA")
                })?;
            if u64::from(slot) + width.bytes() as u64 > image.size_of_image() {
                bail!(
                    "delay-load import {index} of `{library}` would be written at RVA {slot:#x}, \
                     outside this image's SizeOfImage {:#x}",
                    image.size_of_image()
                );
            }
            imports.push(PeImport {
                library: library.clone(),
                name,
                iat_rva: slot,
            });
            index += 1;
        }
    }

    Ok(imports)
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

impl FunctionExecutor<'_> {
    /// Give every import of `image` a trampoline and write it into the image's
    /// import address table.
    ///
    /// Must run **after**
    /// [`install_windows_environment`](Self::install_windows_environment) —
    /// there are no trampoline addresses before it — and again after any
    /// [`reset_for_reuse`](Self::reset_for_reuse), which drops both the
    /// environment and the overlay the IAT was written into. Both facts are
    /// argued in this module's header.
    ///
    /// Idempotent: [`WindowsEnvironment::declare`] returns the address a name
    /// already has, so re-binding the same image writes the same values back.
    ///
    /// `image` is the caller's, not this executor's, because a
    /// [`FunctionExecutor`] holds `&dyn ProcessTrait` and cannot ask a trait
    /// object for a `PeImage`. Pass [`PeProcess::image`](crate::PeProcess::image).
    /// Nothing checks that it is the *same* image the executor's process
    /// mapped — it cannot — so passing a different one writes addresses into
    /// wherever that image's IAT would be, which is a caller error the type
    /// system here has no way to refuse.
    pub fn bind_pe_imports(&mut self, image: &PeImage) -> Result<ImportBinding> {
        let imports = read_pe_imports(image)?;
        self.bind_import_list(image, imports)
    }

    /// Like [`Self::bind_pe_imports`], but for the delay-load IAT.
    ///
    /// Optional: Windows normally fills these slots on first use. Call this when
    /// the host wants delay-loaded APIs bound up front (analysis, or images that
    /// skip the delay helper). An image with no delay-load directory binds
    /// nothing and returns an empty [`ImportBinding`].
    pub fn bind_pe_delay_imports(&mut self, image: &PeImage) -> Result<ImportBinding> {
        let imports = read_pe_delay_imports(image)?;
        self.bind_import_list(image, imports)
    }

    /// Shared binder for ordinary and delay-load import lists.
    fn bind_import_list(
        &mut self,
        image: &PeImage,
        imports: Vec<PeImport>,
    ) -> Result<ImportBinding> {
        // The check that replaced "is this AMD64" when X6 lifted the PE32
        // refusal, and it is a **stronger** one: the image's width has to agree
        // with the *guest's*, not with a constant.
        //
        // `image` is the caller's, and this function has no way to prove it is
        // the image the executor's process mapped — the doc comment on
        // [`Self::bind_pe_imports`] says so. But it can prove the two are the
        // same width, and that is the failure that matters: a PE32 image bound
        // in an x64 executor takes its trampolines from the x64 band above
        // 4 GiB, and a PE32+ image bound in a 32-bit one gets a `Mode32` guest
        // calling through 8-byte slots. The first is caught again at the store
        // by `ThunkWidth::encode`, loudly; the second is not caught anywhere
        // else at all.
        let image_architecture = if image.is_64_bit() {
            ProcessArchitecture::X64
        } else {
            ProcessArchitecture::X86
        };
        let guest = self.vm_context.architecture();
        if image_architecture != guest {
            bail!(
                "this image is machine {:#06x} ({image_architecture:?}) and this executor's guest is {guest:?}. Binding across the two would take the trampoline addresses from the {guest:?} address-space layout and store them in {}-byte import slots, which at best refuses at the first slot and at worst writes a plausible address the guest calls",
                image.machine(),
                ThunkWidth::of(image).bytes(),
            );
        }

        let width = ThunkWidth::of(image);
        let base = image.base();

        // Two disjoint field borrows, the same dance `heap_alloc` does and for
        // the same reason: the environment and the engine are separate fields,
        // and going through `windows_environment()` would borrow all of `self`.
        let environment: &mut WindowsEnvironment = self.environment.as_mut().context(
            "install_windows_environment() must run before there are trampolines to bind imports \
             to — the trampoline region's address is chosen by probing the guest address space \
             when the environment is installed, so it does not exist until then",
        )?;
        let engine = &mut self.vm_context.engine;

        let mut entries = Vec::with_capacity(imports.len());
        for import in imports {
            let name = import.trampoline_name();

            // `declare` reserves a slot without a handler and returns the
            // existing address if the name already has one, so a shimmed import
            // keeps its handler and an unshimmed one gets a real address to
            // fail at. This one call is the "every import gets a trampoline"
            // rule.
            let trampoline = environment
                .declare(&name)
                .with_context(|| format!("reserving a trampoline for `{name}`"))?;
            let implemented = environment.is_implemented(&name);

            let iat_address = base + u64::from(import.iat_rva);
            let bytes = width.encode(trampoline).with_context(|| {
                format!("writing the trampoline for `{name}` into the import address table")
            })?;
            debug_assert_eq!(bytes.len(), width.bytes());

            // `write_code`, not `write`: the IAT normally lives in `.rdata`,
            // which is mapped read-only, and on Windows the loader writes it
            // before the page rights are what the section table asked for. A
            // permission-respecting write would fail on every ordinary image.
            engine
                .memory
                .write_code(iat_address, &bytes)
                .with_context(|| {
                    format!(
                        "writing the import address table slot for `{name}` at {iat_address:#x}"
                    )
                })?;

            entries.push(BoundImport {
                import,
                name,
                iat_address,
                trampoline,
                implemented,
            });
        }

        Ok(ImportBinding { entries })
    }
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
        assert_eq!(import.trampoline_name(), "WS2_32.dll#115");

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
}
