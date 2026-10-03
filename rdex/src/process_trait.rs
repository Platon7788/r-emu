//! What the executor needs to know about a process, whatever it came from.
//!
//! [`ProcessTrait`] is the seam between "where the bytes came from" and
//! "running code against them": a minidump
//! ([`MinidumpLoader`](crate::MinidumpLoader)) and a PE loaded from disk
//! ([`PeProcess`](crate::PeProcess)) both implement it, and nothing above this
//! line knows which it has.
//!
//! Most methods have defaults that answer *"I do not have that"* rather than a
//! plausible value — no thread context, no synthetic PEB, no guessed
//! protections. That is the point: a new source implements the few it can
//! really answer, and a caller can tell an absent answer from an invented one.
//!
//! # The defaulted surface, as one table
//!
//! Hardening waves 3 and 4 added the defaulted methods one at a time, each
//! with its own reason; this is the whole of it in one place, reviewed as one
//! surface (wave 5). Every row is additive — a `ProcessTrait` implementor
//! outside this crate (VectRE imports the trait) compiles unchanged — and no
//! signature here has moved since the method landed.
//!
//! | method | default | [`MinidumpLoader`](crate::MinidumpLoader) | [`PeProcess`](crate::PeProcess) |
//! |---|---|---|---|
//! | [`get_thread_context`](ProcessTrait::get_thread_context) | `Ok(None)` | the main thread's captured `CONTEXT` | default: a PE file ran no thread |
//! | [`captured_ranges`](ProcessTrait::captured_ranges) | empty | the dump's memory ranges | the image, the TEB and the PEB |
//! | [`protections_are_synthetic`](ProcessTrait::protections_are_synthetic) | `false` | whether the dump carried no `MemoryInfoListStream` | `false`, explicitly: sections say |
//! | [`teb_is_synthetic`](ProcessTrait::teb_is_synthetic) | `false` | default: the TEB is the thread's own | `true`: the TEB was built |
//! | [`synthetic_peb`](ProcessTrait::synthetic_peb) | `None` | default: the PEB is the process's own | `Some`: the PEB was built |
//! | [`guessed_protection_regions`](ProcessTrait::guessed_protection_regions) | empty | the ranges a `MemoryInfoListStream` did not describe, or described with no Win32 constant | default: nothing is guessed |
//! | [`dynamic_function_tables`](ProcessTrait::dynamic_function_tables) | empty | the `FunctionTableStream` (13) | default: a PE has only `.pdata` |
//! | [`handles`](ProcessTrait::handles) | empty | the `HandleDataStream` (12) | default: no process ever ran |
//!
//! The `&MinidumpLoader` impl forwards every row to the owner rather than
//! leaving any to the default, so the two cannot disagree. The test-only
//! implementors under `rdex/tests/` (`BareProcess` and its siblings) take
//! the defaults, which is what the defaults are for.

use crate::thread_context::ThreadContext;
use anyhow::Result;
use remu64::memory::MemoryTrait;
use std::sync::Arc;

/// The memory a process source hands out: a shared, read-through backing the
/// executor wraps in a [`CowMemory`](remu64::CowMemory) so that the guest's
/// writes land in an overlay and the source's bytes stay as they were.
///
/// `Arc` so a process memory can cross threads and live in a salsa input;
/// cloning is a refcount bump, once per process, never on the access path.
/// `Send + Sync` are part of the type on purpose: the consumer this was
/// changed for (VectRE, 2026-09-18) keeps its inputs in a database that
/// requires both, and an `Engine<CowMemory<VmMemory>>` is `Send` because this
/// is — `rdex/tests/vm_memory_send_test.rs` pins that at compile time. The
/// alias used to be `Rc<dyn MemoryTrait>`, which forced that consumer to copy
/// every captured range of a dump into its own `Vec<u8>` to get it across.
///
/// A mutator (`map`, `write`, `protect`, …) called *through* the `Arc` while
/// another clone is alive panics rather than racing; nothing in `rdex` does
/// that — the `CowMemory` around it only ever reads its base.
pub type VmMemory = Arc<dyn MemoryTrait + Send + Sync + 'static>;

/// Process trait that provides process metadata and creates memory objects
pub trait ProcessTrait {
    /// Module information
    fn get_module_by_name(&self, name: &str) -> Option<ModuleInfo>;
    /// The load address of a module named `name`, matched the same way
    /// [`get_module_by_name`](Self::get_module_by_name) matches.
    fn get_module_base_address(&self, name: &str) -> Option<u64>;
    /// Every module the process source knows about, in whatever order it
    /// holds them — not sorted by address, so a caller doing a range search
    /// wants [`find_module_for_address`](Self::find_module_for_address)
    /// instead of a binary search over this.
    fn list_modules(&self) -> Vec<ModuleInfo>;
    /// The module containing `address`, as a [`ModuleHit`]: its bare file
    /// name, its base, and `address - base` — the **offset**, already
    /// computed, in a field that says so.
    ///
    /// This used to return `(String, u64, u64)`, the same shape as
    /// [`MinidumpLoader::list_modules`](crate::MinidumpLoader::list_modules)'s
    /// `(name, base, size)`, and the two were easy to swap: the compiler
    /// could not tell an offset from a size, and the handoff to VectRE had
    /// to warn about it in prose. VectRE asked for the field to be named
    /// (`rdex-requests-2026-09-18` §A5), and it is — hardening wave 5, task 7.
    ///
    /// `name` is the bare file name rather than the recorded path, because
    /// that is what a symbolized address is labelled with.
    fn find_module_for_address(&self, address: u64) -> Option<ModuleHit>;

    /// Create memory object for this process (returns an `Arc` trait object)
    fn create_memory(&self) -> Result<VmMemory>;

    /// Thread context (for TEB and other thread-specific data)
    fn get_teb_address(&self) -> Result<u64>;

    /// The TEB [`get_teb_address`](Self::get_teb_address) answers, with how
    /// it was proven (task PEB-TEB64 fix round 1): the tier a caller that
    /// hangs FS or GS off it can see — the TEB's own self-pointer, its WOW64
    /// sibling's, or (weakest) an uncaptured listed TEB whose width the other
    /// threads prove, or (lowest) `Unverified`: a dump carrying no TEB page,
    /// where the thread list's address is taken by the standard writers'
    /// convention. **A caller that uses `get_teb_address` must check this**
    /// and record `ProvenTeb::unverified_note` (`PE0180`) for an
    /// `Unverified` TEB: `get_teb_address` has no diagnostics sink.
    ///
    /// Defaults to `Ok(None)`: a source whose TEB is not read out of a
    /// capture has no proof to give (a [`PeProcess`](crate::PeProcess)
    /// builds its own TEB). **Who answers:**
    /// [`MinidumpLoader`](crate::MinidumpLoader), through
    /// `main_thread_teb`; `None` for an ARM64 dump.
    fn teb_proof(&self) -> Result<Option<crate::teb_worlds::ProvenTeb>> {
        Ok(None)
    }

    /// The captured CPU state of the process's main thread, if this process
    /// source has one.
    ///
    /// Defaults to `Ok(None)` — "I have no register state to offer" — so an
    /// implementor that only knows about modules and memory keeps compiling and
    /// behaving exactly as before. A caller that gets `None` should set up
    /// registers itself rather than assume zeroes were intended.
    ///
    /// `Err` is reserved for "there should be thread state here and it is
    /// broken": a truncated context, or a dump of a process that is not
    /// x86-64.
    ///
    /// **Who answers:** [`MinidumpLoader`](crate::MinidumpLoader) — the main
    /// thread's context out of the dump, through `main_thread_context`.
    /// [`PeProcess`](crate::PeProcess) takes the default: a PE file ran no
    /// thread, so the executor sets the registers up itself.
    fn get_thread_context(&self) -> Result<Option<ThreadContext>> {
        Ok(None)
    }

    /// The `(start, end)` byte ranges this process source actually captured.
    ///
    /// The zero-page filler needs these to know which faults it must *not*
    /// answer, and until this existed there was no way to ask: by the time the
    /// engine holds the memory it is a `CowMemory<Arc<dyn MemoryTrait>>`, which
    /// has erased whichever concrete backing knows the answer. The process is
    /// the one thing a [`FunctionExecutor`](crate::FunctionExecutor) still
    /// holds concretely, so the question belongs here.
    ///
    /// Defaults to empty — "I have no captured-range list to offer" — which is
    /// the honest answer for a source that maps everything it has. Note that
    /// empty is also what the filler treats as "nothing is protected", so a
    /// backing that *does* have partial coverage must override this rather than
    /// leave the default.
    ///
    /// **Who answers:** both. [`MinidumpLoader`](crate::MinidumpLoader)
    /// reports the dump's memory ranges; [`PeProcess`](crate::PeProcess)
    /// reports the whole image, the TEB and the PEB it built, overriding the default precisely
    /// because empty would read as "nothing is protected" to the filler.
    fn captured_ranges(&self) -> Vec<(u64, u64)> {
        Vec::new()
    }

    /// Whether the memory permissions this process source reports are invented
    /// rather than recorded.
    ///
    /// `true` means nothing in the source described protections at all, so
    /// every region was stamped with a guess. An analysis that concludes "this
    /// page was writable" off such a source has concluded nothing.
    ///
    /// Defaults to `false`: a source that says nothing about this is taken to
    /// be reporting real permissions, which is the pre-existing assumption
    /// every caller already makes.
    ///
    /// **Who answers:** [`MinidumpLoader`](crate::MinidumpLoader) — `true`
    /// when the dump carried no `MemoryInfoListStream`, so every region's
    /// rights were guessed. [`PeProcess`](crate::PeProcess) writes `false`
    /// out explicitly rather than taking the default, because there it is a
    /// real answer: every page's rights come from its section's
    /// `Characteristics`.
    fn protections_are_synthetic(&self) -> bool {
        false
    }

    /// Whether the TEB this source reports was **built** rather than captured.
    ///
    /// A dump records a TEB a real thread really had: its `ClientId` is the id
    /// the process ran under, its PEB pointer reaches the process's own PEB,
    /// its stack bounds are the ones the thread was using. A PE file records
    /// none of that, so [`PeProcess`](crate::PeProcess) invents one — and a
    /// caller that reads a conclusion out of a TEB needs to know which kind it
    /// is holding.
    ///
    /// It is a trait method rather than a doc comment on the implementor
    /// because "recorded as synthetic" has to be something a caller can *ask*.
    /// A [`FunctionExecutor`](crate::FunctionExecutor) holds
    /// `&dyn ProcessTrait` and nothing else, so a fact stated only on the
    /// concrete type is a fact no consumer can reach.
    ///
    /// Defaults to `false`, which is the honest answer for the source that had
    /// one all along.
    ///
    /// **Who answers:** [`PeProcess`](crate::PeProcess) — `true`, it built
    /// the TEB. [`MinidumpLoader`](crate::MinidumpLoader) takes the default:
    /// the TEB is the thread's own, captured.
    fn teb_is_synthetic(&self) -> bool {
        false
    }

    /// The **synthetic** PEB this source built, if it had to build one.
    ///
    /// `None` is the answer for a dump, and it is not "there is no PEB" — a
    /// dump's PEB is *real*, captured from a process that ran, and nothing in
    /// this crate is entitled to an opinion about which of its fields are
    /// meaningful. `Some` means every field was either chosen here with a
    /// reason or is not modelled at all, which is what lets
    /// [`ExecutionHooks`](crate::ExecutionHooks) refuse a read of the second
    /// kind by name instead of answering it with a mapped zero.
    ///
    /// Returned by value rather than by reference because
    /// [`FunctionExecutor`](crate::FunctionExecutor) holds `&dyn ProcessTrait`
    /// and needs the answer to outlive a borrow of the process across a run
    /// that also borrows the engine mutably. [`crate::SyntheticPeb`] is a
    /// handful of integers; cloning it once per run is not a cost worth a
    /// lifetime.
    ///
    /// **Who answers:** [`PeProcess`](crate::PeProcess) — `Some`, the PEB it
    /// built. [`MinidumpLoader`](crate::MinidumpLoader) takes the default:
    /// the dump's PEB is real, and `None` says so.
    fn synthetic_peb(&self) -> Option<crate::peb::SyntheticPeb> {
        None
    }

    /// Individual `(base_address, size)` ranges whose permission was guessed,
    /// for a source whose protections are otherwise real.
    ///
    /// Always empty when [`protections_are_synthetic`](Self::protections_are_synthetic)
    /// is `true` — there, *every* region is a guess and the flag already says
    /// so. Defaults to empty.
    ///
    /// **Who answers:** [`MinidumpLoader`](crate::MinidumpLoader) — the
    /// ranges a `MemoryInfoListStream` was present for but did not describe, or
    /// described with a value that is no Win32 constant.
    /// [`PeProcess`](crate::PeProcess) takes the default: nothing there is
    /// guessed.
    fn guessed_protection_regions(&self) -> Vec<(u64, usize)> {
        Vec::new()
    }

    /// The function tables the process registered at run time with
    /// `RtlAddFunctionTable` / `RtlAddGrowableFunctionTable` /
    /// `RtlInstallFunctionTableCallback` — JIT'd code's unwind data, which
    /// lives in no module's `.pdata`.
    ///
    /// The `RtlLookupFunctionEntry` shim consults these for a `ControlPc` in
    /// no module, the way Windows' own consults the process's dynamic table
    /// list after its inverted function table misses. Defaults to empty —
    /// "this source recorded no dynamic tables" — which is the honest answer
    /// for a PE file, whose only table is its `.pdata`; a minidump carries
    /// them in `FunctionTableStream` (13) and
    /// [`MinidumpLoader`](crate::MinidumpLoader) overrides this to read it.
    ///
    /// **Who answers:** [`MinidumpLoader`](crate::MinidumpLoader), from the
    /// stream. [`PeProcess`](crate::PeProcess) takes the default.
    fn dynamic_function_tables(&self) -> Vec<DynamicFunctionTable> {
        Vec::new()
    }

    /// The process's own handle table, as the source recorded it: every
    /// `HANDLE` the process held when it was captured, with the kernel type
    /// and the object name behind each.
    ///
    /// Defaults to empty — "I have no handle table to offer" — which is the
    /// honest answer for a PE loaded from disk, where no process ever ran.
    /// A minidump written with `MiniDumpWithHandleData` overrides it from
    /// its `HandleDataStream`, and
    /// [`FunctionExecutor::install_windows_environment`](crate::FunctionExecutor::install_windows_environment)
    /// seeds the emulated object table from the answer, so a `HANDLE` the
    /// dump's memory holds resolves to an object of the right kind and name
    /// rather than to "a handle this environment never issued". Empty means
    /// nothing is seeded, which is exactly the behaviour every source had
    /// before this method existed.
    ///
    /// **Who answers:** [`MinidumpLoader`](crate::MinidumpLoader), from the
    /// `HandleDataStream` (12) when the dump has one — empty otherwise.
    /// [`PeProcess`](crate::PeProcess) takes the default.
    fn handles(&self) -> Vec<HandleEntry> {
        Vec::new()
    }

    /// Architecture information
    fn get_architecture(&self) -> ProcessArchitecture;
}

/// One dynamic function table a process registered, as a dump's
/// `FunctionTableStream` (13) recorded it — one `MINIDUMP_FUNCTION_TABLE_DESCRIPTOR`
/// with the `RUNTIME_FUNCTION` entries that followed it.
///
/// The three addresses are the ones `ntdll`'s `DYNAMIC_FUNCTION_TABLE`
/// carries: `RtlAddFunctionTable(table, count, base)` records `base` and
/// computes the range from the entries (`base + min(BeginAddress)` to
/// `base + max(EndAddress)`, measured 2026-09-18 on this project's host by
/// `tests/minidump_streams_host_oracle.rs`), while
/// `RtlAddGrowableFunctionTable` takes the range explicitly and it may be
/// wider than the entries cover. A `ControlPc` is in this table when
/// `min_address <= pc < max_address`, and the entry that holds it is the one
/// whose `begin..end` (RVAs from `base_address`) contains `pc - base_address`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DynamicFunctionTable {
    /// `MinimumAddress`: the first address the table answers for.
    pub min_address: u64,
    /// `MaximumAddress`: one past the last address the table answers for.
    pub max_address: u64,
    /// `BaseAddress`: what the entries' RVAs are relative to — the
    /// `*ImageBase` `RtlLookupFunctionEntry` writes for a hit here.
    pub base_address: u64,
    /// Where the registered `RUNTIME_FUNCTION` array lived in the process
    /// (`DYNAMIC_FUNCTION_TABLE::FunctionTable`, out of the native descriptor
    /// the stream carries beside each of its own). It is the pointer
    /// `RtlLookupFunctionEntry` answers with, plus twelve times the index —
    /// the entry *in the process's own table*, not a copy — so the shim can
    /// answer the same address. Zero for a callback table
    /// (`RtlInstallFunctionTableCallback`), which has no array to point at.
    pub function_table: u64,
    /// The entries, in the order the process registered them: RVAs from
    /// `base_address`. Empty for a callback table, whose entries the writer
    /// could not enumerate.
    pub entries: Vec<crate::pe_exception::PeRuntimeFunction>,
}

/// One entry of a process's handle table, as the process source recorded it
/// — for a minidump, one `MINIDUMP_HANDLE_DESCRIPTOR` (or `_2`) of the
/// `HandleDataStream`.
///
/// The strings are the kernel's own: `type_name` is the object type's name as
/// `NtQueryObject(ObjectTypeInformation)` spells it (`Event`, `Mutant`,
/// `Semaphore`, `File`, `Key`, `Section`, …), and `object_name` is the full
/// NT path the object is reachable under (`\Sessions\1\BaseNamedObjects\x`
/// for an event created as `x` in session 1), or empty for an object that has
/// no name. Nothing here shortens or interprets either; the object table's
/// seed does, and says how.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HandleEntry {
    /// The `HANDLE` value the process held.
    pub handle: u64,
    /// The kernel object type's name; empty when the source recorded none.
    pub type_name: String,
    /// The object's NT path; empty for an unnamed object.
    pub object_name: String,
    /// `MINIDUMP_HANDLE_DESCRIPTOR::Attributes`. Measured **zero** on every
    /// entry a modern `dbghelp` writes, an inheritable handle included
    /// (`tests/minidump_streams_host_oracle.rs` pins that), so nothing seeds
    /// per-handle flags from it.
    pub attributes: u32,
    /// `MINIDUMP_HANDLE_DESCRIPTOR::GrantedAccess`: the access mask the
    /// handle was opened with — `EVENT_ALL_ACCESS` for a `CreateEventW`
    /// handle, say.
    pub granted_access: u32,
}

/// What [`ProcessTrait::find_module_for_address`] answers: the module an
/// address falls in, and where in it.
///
/// `offset` is `address - base` and **not** the module's size, which is
/// [`ModuleInfo::size`]'s; the two were one unlabelled `u64` each until this
/// type existed, and `rdex/tests/pe_process_test.rs` pins that the field is
/// the offset.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct ModuleHit {
    /// The image's bare file name, directory trimmed.
    pub name: String,
    /// Where the image is mapped in the guest.
    pub base: u64,
    /// `address - base`: how far into the image the address is.
    pub offset: u64,
}

/// Information about a loaded module
#[derive(Debug, Clone)]
pub struct ModuleInfo {
    /// The image's file name, as the process source recorded it. Whether it
    /// carries a directory depends on the source, which is why
    /// [`ProcessTrait::find_module_for_address`] does its own trimming rather
    /// than trusting this.
    pub name: String,
    /// Where the image is mapped in the guest — its *actual* load address,
    /// which is the preferred base from the PE headers only when nothing
    /// relocated it.
    pub base_address: u64,
    /// The mapped size of the image, so `base_address .. base_address + size`
    /// is the range that belongs to it.
    pub size: u64,
    /// The full path, when the source recorded one.
    pub path: Option<String>,
}

/// Supported process architectures
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcessArchitecture {
    /// 32-bit x86. Runs, in [`remu64::EngineMode::Mode32`], with the 32-bit
    /// address-space layout and `FS` carrying the TEB.
    X86,
    /// 64-bit x86. Runs, in [`remu64::EngineMode::Mode64`], with `GS`
    /// carrying the TEB.
    X64,
    /// 64-bit ARM. Reported when a dump says so, and **refused** by everything
    /// that would have to execute it: `AddressSpaceLayout::for_architecture`,
    /// `VMContext`'s constructor and `SyntheticPeb::new` each `bail!` on it by
    /// name. It is here so an ARM64 dump is rejected for what it is instead of
    /// being mistaken for x64 — which is also why
    /// [`pointer_width_bits`](Self::pointer_width_bits) still answers 64 for it
    /// rather than pretending the variant cannot occur.
    Arm64,
}

impl ProcessArchitecture {
    /// How wide a pointer is in this guest.
    ///
    /// `Arm64` answers 64 because that is the truth about the architecture, not
    /// a claim that rdex can run it — the places that cannot are
    /// [`AddressSpaceLayout::for_architecture`](crate::AddressSpaceLayout::for_architecture)
    /// and [`VMContext::new`](crate::VMContext), and both refuse it by name.
    pub fn pointer_width_bits(self) -> u32 {
        match self {
            ProcessArchitecture::X86 => 32,
            ProcessArchitecture::X64 | ProcessArchitecture::Arm64 => 64,
        }
    }

    /// The highest address a user-mode pointer in this guest can hold.
    ///
    /// For `X86` that is `0xFFFF_FFFF` — the width limit, which is what the
    /// truncated-pointer argument is about. For the 64-bit architectures it is
    /// the top of the low canonical half; an address above it is not a large
    /// pointer but an unrepresentable one.
    pub fn max_user_address(self) -> u64 {
        match self {
            ProcessArchitecture::X86 => crate::address_space::MAX_USER_ADDRESS_32,
            ProcessArchitecture::X64 | ProcessArchitecture::Arm64 => {
                crate::address_space::MAX_USER_ADDRESS_64
            }
        }
    }
}
