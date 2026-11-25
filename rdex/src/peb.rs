//! The synthetic process environment block, and the fields it refuses to
//! invent.
//!
//! # Why this exists: the two input formats disagreed about the same function
//!
//! On the **dump** path the TEB is real. `thread_context.rs` points `GS_BASE`
//! at the dump's own TEB, so a guest that executes `mov rax, gs:[0x60]` gets
//! the address the dumped process's PEB really had and — where the dump
//! captured that page — the process's real `ImageBaseAddress`, `ProcessHeap`
//! and `BeingDebugged`.
//!
//! On the **PE** path there was nothing behind that field. `TEB.PEB` was zero,
//! so the *same function* either faulted on the dereference or read invented
//! zeroes, depending only on which file the analyst happened to have. That is
//! not a missing feature; it is the two input formats disagreeing about the
//! same code, which is what production plan item **X8** exists to stop and what
//! the finish-line 2×2 exists to prevent.
//!
//! `rdex/tests/peb_cross_format_oracle.rs` is the deliverable: one function,
//! `mov rax, gs:[0x60]; mov rax, [rax+0x10]; ret`, run from a PE and from a
//! minidump Windows itself wrote, required to answer each input's own image
//! base.
//!
//! # Which fields are modelled was measured, not listed
//!
//! A PEB has about seventy fields. Transcribing a header and zeroing the rest
//! is the silent-wrong-answer shape this crate keeps removing: a guest reads
//! `PEB.Ldr`, gets an invented zero, takes its "no loader data" path and
//! produces a confident wrong answer thousands of instructions later.
//!
//! So `remu64-coverage --peb` sweeps the same 101-binary sample the instruction
//! and import numbers are taken over, finds every `gs:[0x60]` / `fs:[0x30]`,
//! and follows the register it lands in to the displacement dereferenced off
//! it. Re-take it with:
//!
//! ```text
//! cargo run --release -p remu64-coverage -- --peb
//! ```
//!
//! **Measured 2026-09-06.** 40 of 58 x64 binaries (69.0%) and 30 of 43 x86
//! binaries (69.8%) reach the PEB at all — 5,075 and 4,776 pointer loads. The
//! field ranking, x64 by binaries reaching it (sites in brackets):
//!
//! | offset | field | binaries | this layer |
//! |---|---|---|---|
//! | `0x30` | `ProcessHeap` | 22 (3455) | **modelled** — the heap band's own handle |
//! | `0x20` | `ProcessParameters` | 19 (189) | **refused** — there is no command line, environment or cwd behind it |
//! | `0x2C0` | `ActivationContextData` | 14 (57) | **refused** |
//! | `0xBC` | `NtGlobalFlag` | 13 (67) | **modelled** — zero, and the reason is below |
//! | `0x10` | `ImageBaseAddress` | 12 (43) | **modelled** — `PeProcess` knows it exactly |
//! | `0x02` | `BeingDebugged` | 12 (42) | **modelled** — zero, and the reason is below |
//! | `0x03` | `BitField` | 8 (31) | **modelled** — one bit is known, the rest are honestly clear |
//! | `0x18` | `Ldr` | 5 (229) | **refused** — see below |
//! | `0xB8` | `NumberOfProcessors` | 3 (18) | **modelled** — the same 1 `GetSystemInfo` reports |
//!
//! The x86 ranking is the same shape at the 32-bit offsets: `ProcessHeap`
//! (`0x18`) 21 binaries and 3,453 sites, `ImageBaseAddress` (`0x08`) 12,
//! `BeingDebugged` (`0x02`) 11, `ProcessParameters` (`0x10`) 10, `BitField` 8,
//! `NtGlobalFlag` (`0x68`) 5, `Ldr` (`0x0C`) 4.
//!
//! ## Why `Ldr` is refused rather than synthesised
//!
//! It was the open question: `rdex` has a module list, so a `PEB_LDR_DATA` with
//! real entries is buildable. The measurement decided it. `Ldr` is reached by
//! **5 of 58** x64 binaries, and the *second* level — a dereference off the
//! `PEB_LDR_DATA` itself, which is what walking the three lists actually costs
//! — by **3**. Against that, a synthetic loader list for a PE-loaded process
//! would contain exactly one module, because Stage 5 loads no dependent DLLs.
//! A guest that walks it would conclude "this process has one module and no
//! `ntdll`" and take a path no real process takes, and it would conclude it
//! *silently*. The refusal costs five binaries a loud error naming the field;
//! the invention would cost every one of them a wrong answer with nothing
//! pointing at the cause.
//!
//! # `BeingDebugged` and `NtGlobalFlag` are a decision about what remu64 is
//!
//! These are read by exactly the code this tool exists to analyse, so what they
//! say is not an implementation detail.
//!
//! Both are **zero**, and that is the truthful answer rather than a convenient
//! one. Nothing is debugging the guest: remu64 is an emulator, not a debugger.
//! There is no debug port, no debug object, no `DBG_*` event, and no
//! `DebugActiveProcess` anywhere in this crate. A guest that checks
//! `BeingDebugged` and finds zero behaves exactly as it would on a clean
//! machine — which is the run an analyst wants — and a guest that finds one
//! would be reacting to a debugger that does not exist.
//!
//! `NtGlobalFlag` follows from the same fact and not separately. Its
//! interesting value, `0x70`
//! (`FLG_HEAP_ENABLE_TAIL_CHECK | FLG_HEAP_ENABLE_FREE_CHECK |
//! FLG_HEAP_VALIDATE_PARAMETERS`), is what the loader sets *because* a debugger
//! was present at process creation. Claiming those bits while
//! [`crate::winapi::heap`] does no tail checking, no free checking and no
//! parameter validation would be a claim about heap behaviour this environment
//! does not have. Zero and zero are one statement, not two.
//!
//! On the **dump** path neither of these is touched: a dump taken under a
//! debugger reports `TRUE`, and it should, because the guest's own inline read
//! of the same byte would. This module only ever writes a PEB it invented.
//!
//! # Where a field cannot be filled honestly, reading it fails
//!
//! The executor refuses requested bytes outside the model unless its overlay
//! witnessed a committed write to those bytes. A supplied zero is a value;
//! an untouched zero merely occupies space. Snapshots keep their own history.
//! [`SyntheticPeb::refuse_read_with_provenance`] is the equivalent public
//! query for callers that supply their own byte-level provenance.

use anyhow::{Context as _, Result, anyhow, bail};
use remu64::memory::MemoryTrait;

use crate::thread_context::ProcessArchitecture;

/// How many processors this environment claims to have: **one**.
///
/// It is a `const` rather than a literal in [`write_system_info`](crate::winapi::environment::write_system_info) because two
/// places now answer the question and they must be the same claim, not two
/// numbers that happen to agree: `GetSystemInfo`'s `dwNumberOfProcessors`, and
/// `PEB.NumberOfProcessors`, which this module fills in for a PE-loaded
/// process and which a guest reads inline instead of calling.
///
/// One, because this environment executes one instruction stream — and because
/// it is the number `ntdll` consults when it decides whether a critical section
/// should spin at all. One processor, zero spin, and [`crate::winapi::sync`] stores
/// zero; the three answers agree because they are one fact.
pub const NUMBER_OF_PROCESSORS: u32 = 1;

/// How much address space the synthetic PEB owns: one page.
///
/// A real x64 PEB is `0x7C8` bytes and a real x86 one `0x480`, so a page covers
/// either with room to spare. The space past the end of a real PEB is refused
/// like any other unmodelled offset — a read there is a guest that has lost
/// track of the structure, and saying so is worth more than a zero.
pub const SYNTHETIC_PEB_SIZE: u64 = 0x1000;

/// `NtTib.ExceptionList`'s terminator: the end of the SEH chain.
///
/// # Why this is in scope even though SEH dispatch is not
///
/// Both plans list exception *dispatch* and unwinding as non-goals, and they
/// stay non-goals. One x86 sub-case is not covered by that and is X8's: a
/// 32-bit function compiled with `__try` writes `FS:[0]` in its **prologue**
/// and restores it in its **epilogue**, with no exception involved. That is
/// ordinary entry and exit — the field has to be readable, writable, and to
/// hold a plausible terminator before the prologue reads it, or the guest
/// pushes a frame whose `Next` link points at whatever was there and then
/// restores that on the way out, corrupting its own chain silently.
///
/// The measurement says how ordinary this is: `remu64-coverage --peb` finds
/// `fs:[0]` touched at **51,514 sites in 42 of the 43** 32-bit sample binaries,
/// which is more sites than every PEB field put together. It is the single most
/// reached thread-environment field there is at 32 bits.
///
/// `0xFFFFFFFF` is what Windows puts there for a thread with no handler
/// registered, so a prologue that saves it and an epilogue that restores it
/// both see what they would have seen.
pub const EXCEPTION_CHAIN_END: u64 = 0xFFFF_FFFF;

/// The TEB fields that reach *this* module's structure, at one guest width.
///
/// Architecture-aware for the reason X8 gives: `GS:[0x60]` at 64 bits against
/// `FS:[0x30]` at 32. A PEB pointer written at the x64 offset in a 32-bit TEB
/// is not a crash, it is a guest reading `ThreadLocalStoragePointer` and
/// dereferencing it as a PEB — the shape Stage 6.3 measured for `LastErrorValue`,
/// where the wrong offset reads back `0` and a guest that just failed takes its
/// success path.
///
/// # This is one statement, and it is the seam with Stage 6.3
///
/// Stage 6.3 lands `winapi::teb::TebLayout`, an architecture-chosen TEB layout
/// whose offsets were *measured* inside a real WoW64 thread rather than
/// tabulated. This structure is X8's copy of the three fields it needs, written
/// against a tree that does not have `TebLayout` yet, and it exists so that
/// nothing in X8 hard-codes `0x60` at a use site.
///
/// **The two have met, and `TebLayout` won.** [`teb_link`] survives only as the
/// place that adds `NtTib.ExceptionList` — which `TebLayout` does not carry,
/// because it is offset `0` in both architectures and so is not a thing an
/// architecture *chooses*. Every other field is now read out of `TebLayout`, so
/// there is one source for them and it is the measured one: 6.3's probe ran
/// inside a real WoW64 thread and reported the x86 `peb_pointer` as `0x30`,
/// which is what X8 had written by hand. The merge was a compile error at the
/// two use sites, exactly as this note promised, rather than a silent
/// divergence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TebLink {
    /// `TEB.NtTib.ExceptionList`, the head of the SEH chain.
    pub exception_list: u64,
    /// `TEB.NtTib.Self`, the TEB's own address stored inside itself.
    pub self_pointer: u64,
    /// `TEB.ProcessEnvironmentBlock`.
    pub peb_pointer: u64,
    /// The width of every pointer above.
    pub pointer_width: u64,
}

/// The TEB offsets `architecture`'s guest code uses to find its PEB and its
/// exception chain.
pub fn teb_link(architecture: ProcessArchitecture) -> Result<TebLink> {
    let layout = crate::teb_worlds::TebLayout::for_architecture(architecture)?;
    Ok(TebLink {
        // Offset 0 in both architectures, so it is not a field `TebLayout`
        // chooses and it is stated here.
        exception_list: 0x00,
        self_pointer: layout.self_pointer(0),
        peb_pointer: layout.peb(0),
        pointer_width: layout.pointer_bytes(),
    })
}

/// One span of the PEB this layer fills in, and what it means.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ModelledField {
    /// Byte offset from the base of the PEB.
    pub offset: u64,
    /// Width in bytes. Pointer fields are the guest's pointer width.
    pub width: u64,
    /// `PEB.` plus this is what an error or a dump of the structure prints.
    pub name: &'static str,
    /// The value written at [`offset`](Self::offset), little-endian, truncated
    /// to [`width`](Self::width).
    pub value: u64,
}

impl ModelledField {
    fn end(&self) -> u64 {
        self.offset + self.width
    }
}

/// The offsets of the PEB fields this layer knows the names of, at one width.
///
/// Two tables rather than one arithmetic rule, because the 32-bit PEB is not
/// the 64-bit one with the pointers narrowed: the `ULONG` fields do not move in
/// step with the `PVOID` ones, and a rule that got that subtly wrong would put
/// `NtGlobalFlag` two fields away from where a guest looks for it.
struct PebOffsets {
    inherited_address_space: u64,
    read_image_file_exec_options: u64,
    being_debugged: u64,
    bit_field: u64,
    image_base_address: u64,
    ldr: u64,
    process_heap: u64,
    number_of_processors: u64,
    nt_global_flag: u64,
    /// `PEB.ApiSetMap`: the pointer to the API-set namespace the kernel
    /// mapped into the process (`apisetschema.dll`'s `.apiset` section).
    /// Read, never written: [`api_set_map_pointer`] follows it out of a
    /// dump's PEB (wave 6 task 7, item 22); the synthetic PEB leaves it
    /// zero and `refuse_read` answers for it like any unmodelled field.
    api_set_map: u64,
    /// Pointer width, and therefore the width of every `PVOID` field above.
    pointer: u64,
    /// Every offset this layer can put a name to, for the refusal message.
    /// Names only — a name here is not a claim that the field is modelled.
    names: &'static [(u64, &'static str)],
}

/// `PEB` offsets on x86-64, from the structure `ntdll` uses.
const X64: PebOffsets = PebOffsets {
    inherited_address_space: 0x00,
    read_image_file_exec_options: 0x01,
    being_debugged: 0x02,
    bit_field: 0x03,
    image_base_address: 0x10,
    ldr: 0x18,
    process_heap: 0x30,
    number_of_processors: 0xB8,
    nt_global_flag: 0xBC,
    api_set_map: 0x68,
    pointer: 8,
    names: &[
        (0x00, "InheritedAddressSpace"),
        (0x01, "ReadImageFileExecOptions"),
        (0x02, "BeingDebugged"),
        (0x03, "BitField"),
        (0x08, "Mutant"),
        (0x10, "ImageBaseAddress"),
        (0x18, "Ldr"),
        (0x20, "ProcessParameters"),
        (0x28, "SubSystemData"),
        (0x30, "ProcessHeap"),
        (0x38, "FastPebLock"),
        (0x40, "AtlThunkSListPtr"),
        (0x48, "IFEOKey"),
        (0x50, "CrossProcessFlags"),
        (0x58, "KernelCallbackTable"),
        (0x68, "ApiSetMap"),
        (0x6C, "TlsExpansionCounter"),
        (0x70, "TlsBitmap"),
        (0x78, "TlsBitmapBits"),
        (0x80, "ReadOnlySharedMemoryBase"),
        (0x88, "SharedData"),
        (0x90, "ReadOnlyStaticServerData"),
        (0x98, "AnsiCodePageData"),
        (0xA0, "OemCodePageData"),
        (0xA8, "UnicodeCaseTableData"),
        (0xB8, "NumberOfProcessors"),
        (0xBC, "NtGlobalFlag"),
        (0xC0, "CriticalSectionTimeout"),
        (0xC8, "HeapSegmentReserve"),
        (0xD0, "HeapSegmentCommit"),
        (0xE8, "NumberOfHeaps"),
        (0xF0, "ProcessHeaps"),
        (0xF8, "GdiSharedHandleTable"),
        (0x118, "OSMajorVersion"),
        (0x11C, "OSMinorVersion"),
        (0x120, "OSBuildNumber"),
        (0x124, "OSPlatformId"),
        (0x128, "ImageSubsystem"),
        (0x2C0, "ActivationContextData"),
        (0x2C8, "ProcessAssemblyStorageMap"),
        (0x2D0, "SystemDefaultActivationContextData"),
        (0x2D8, "SystemAssemblyStorageMap"),
        (0x320, "FlsBitmap"),
        (0x368, "pImageHeaderHash"),
        (0x370, "TracingFlags"),
        (0x378, "CsrServerReadOnlySharedMemoryBase"),
    ],
};

/// `PEB` offsets on x86.
const X86: PebOffsets = PebOffsets {
    inherited_address_space: 0x00,
    read_image_file_exec_options: 0x01,
    being_debugged: 0x02,
    bit_field: 0x03,
    image_base_address: 0x08,
    ldr: 0x0C,
    process_heap: 0x18,
    number_of_processors: 0x64,
    nt_global_flag: 0x68,
    api_set_map: 0x38,
    pointer: 4,
    names: &[
        (0x00, "InheritedAddressSpace"),
        (0x01, "ReadImageFileExecOptions"),
        (0x02, "BeingDebugged"),
        (0x03, "BitField"),
        (0x04, "Mutant"),
        (0x08, "ImageBaseAddress"),
        (0x0C, "Ldr"),
        (0x10, "ProcessParameters"),
        (0x14, "SubSystemData"),
        (0x18, "ProcessHeap"),
        (0x1C, "FastPebLock"),
        (0x20, "AtlThunkSListPtr"),
        (0x24, "IFEOKey"),
        (0x28, "CrossProcessFlags"),
        (0x2C, "KernelCallbackTable"),
        (0x38, "ApiSetMap"),
        (0x3C, "TlsExpansionCounter"),
        (0x40, "TlsBitmap"),
        (0x44, "TlsBitmapBits"),
        (0x4C, "ReadOnlySharedMemoryBase"),
        (0x50, "SharedData"),
        (0x54, "ReadOnlyStaticServerData"),
        (0x58, "AnsiCodePageData"),
        (0x5C, "OemCodePageData"),
        (0x60, "UnicodeCaseTableData"),
        (0x64, "NumberOfProcessors"),
        (0x68, "NtGlobalFlag"),
        (0x70, "CriticalSectionTimeout"),
        (0x78, "HeapSegmentReserve"),
        (0x7C, "HeapSegmentCommit"),
        (0x88, "NumberOfHeaps"),
        (0x90, "ProcessHeaps"),
        (0xA4, "OSMajorVersion"),
        (0xA8, "OSMinorVersion"),
        (0xAC, "OSBuildNumber"),
        (0xB0, "OSPlatformId"),
        (0xB4, "ImageSubsystem"),
        (0x1D4, "ActivationContextData"),
        (0x1D8, "ProcessAssemblyStorageMap"),
        (0x1DC, "SystemDefaultActivationContextData"),
        (0x1E0, "SystemAssemblyStorageMap"),
        (0x1E8, "MinimumStackCommit"),
        (0x240, "FlsBitmap"),
    ],
};

fn offsets_for(architecture: ProcessArchitecture) -> Result<&'static PebOffsets> {
    match architecture {
        ProcessArchitecture::X64 => Ok(&X64),
        ProcessArchitecture::X86 => Ok(&X86),
        // The same refusal `AddressSpaceLayout::for_architecture` makes, for
        // the same reason: a PEB laid out at guessed offsets for a guest whose
        // first instruction cannot be decoded is a plausible-looking structure
        // in a process that will never run.
        ProcessArchitecture::Arm64 => {
            bail!("rdex has no PEB layout for ARM64: this emulator executes x86 and x86-64 only")
        }
    }
}

/// The offset of `PEB.ApiSetMap` at `architecture`: `0x68` on x64, `0x38`
/// on x86 — the same two tables every other field here comes from, so the
/// offset is stated once and named in [`SyntheticPeb::field_name`]'s
/// answer for it.
///
/// Wave 6 task 7 (VectRE item 22): a dump carries the API-set map the
/// kernel mapped into the process, and this is where the PEB says it is.
pub fn api_set_map_offset(architecture: ProcessArchitecture) -> Result<u64> {
    Ok(offsets_for(architecture)?.api_set_map)
}

/// `PEB.ApiSetMap` read out of the PEB at `peb` in `memory`: the address of
/// the `API_SET_NAMESPACE` the process resolves `api-ms-*` / `ext-ms-*`
/// contracts through, at the pointer width `architecture` implies.
///
/// A zero pointer is refused by name rather than handed on: the PEB was
/// synthesised (this crate's own, for a file), or the dump captured the
/// field as zero, and either way there is no map at address zero to read.
/// A read that fails — a dump without the PEB's page — is an error naming
/// the address. `crate::apiset::ApiSetMap::from_memory` takes the result.
pub fn api_set_map_pointer(
    memory: &dyn MemoryTrait,
    peb: u64,
    architecture: ProcessArchitecture,
) -> Result<u64> {
    let offsets = offsets_for(architecture)?;
    let at = peb.checked_add(offsets.api_set_map).ok_or_else(|| {
        anyhow!(
            "the PEB at {peb:#x} is too close to the end of the address space to hold ApiSetMap at offset {:#x}",
            offsets.api_set_map
        )
    })?;
    let pointer = match offsets.pointer {
        8 => memory.read_u64(at).map_err(|error| anyhow!("{error}")),
        _ => memory
            .read_u32(at)
            .map(u64::from)
            .map_err(|error| anyhow!("{error}")),
    }
    .with_context(|| {
        format!("reading PEB.ApiSetMap at {at:#x} (PEB {peb:#x}, {architecture:?})")
    })?;
    if pointer == 0 {
        bail!(
            "PEB.ApiSetMap at {at:#x} (PEB {peb:#x}, {architecture:?}) is zero: this PEB names no API-set map — a synthetic PEB, or a dump that did not capture the field"
        );
    }
    Ok(pointer)
}

/// A PEB `rdex` built, because the input was a file rather than a dump.
///
/// Construct it with [`new`](Self::new), write it into a freshly mapped region
/// with [`write_into`](Self::write_into), and let
/// [`refuse_read`](Self::refuse_read) answer for everything it does not model.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyntheticPeb {
    architecture: ProcessArchitecture,
    base: u64,
    image_base: u64,
    process_heap: u64,
    dynamically_relocated: bool,
    number_of_processors: u32,
}

impl SyntheticPeb {
    /// A PEB at `base` for a process whose image is at `image_base` and whose
    /// `GetProcessHeap` will answer `process_heap`.
    ///
    /// `dynamically_relocated` is whether the image was mapped somewhere other
    /// than its preferred base, which is the one bit of `BitField` that has a
    /// true answer here rather than a default one.
    ///
    /// `process_heap` is required rather than optional, and it is the heap
    /// band's own base — the value [`HeapAllocator::handle`](crate::winapi::HeapAllocator::handle)
    /// returns — because a second heap address invented here is a second fact
    /// that can disagree with the first. `GetProcessHeap` and a guest's own
    /// `PEB.ProcessHeap` read have to be the same number or a guest that mixes
    /// the two frees into a heap that does not own the block.
    pub fn new(
        architecture: ProcessArchitecture,
        base: u64,
        image_base: u64,
        process_heap: u64,
        dynamically_relocated: bool,
    ) -> Result<Self> {
        let _ = offsets_for(architecture)?;
        if base.checked_add(SYNTHETIC_PEB_SIZE).is_none() {
            bail!("synthetic PEB range exceeds the address space");
        }
        if !base.is_multiple_of(remu64::DEFAULT_PAGE_SIZE) {
            bail!(
                "the synthetic PEB base {base:#x} is not page-aligned ({:#x}); MemoryTrait::map \
                 asserts alignment rather than reporting it, so this is refused here instead of \
                 aborting the process later",
                remu64::DEFAULT_PAGE_SIZE
            );
        }
        Ok(Self {
            architecture,
            base,
            image_base,
            process_heap,
            dynamically_relocated,
            number_of_processors: NUMBER_OF_PROCESSORS,
        })
    }

    /// Where the PEB was placed.
    pub fn base(&self) -> u64 {
        self.base
    }

    /// How much space it owns. Always [`SYNTHETIC_PEB_SIZE`].
    pub fn size(&self) -> u64 {
        SYNTHETIC_PEB_SIZE
    }

    /// One past the last byte.
    pub fn end(&self) -> u64 {
        self.base + SYNTHETIC_PEB_SIZE
    }

    /// The guest this PEB is laid out for.
    pub fn architecture(&self) -> ProcessArchitecture {
        self.architecture
    }

    /// The heap handle `PEB.ProcessHeap` names.
    pub fn process_heap(&self) -> u64 {
        self.process_heap
    }

    /// The same PEB with `ProcessHeap` pointing at `handle` instead.
    ///
    /// [`WindowsEnvironment::with_heap_region`](crate::WindowsEnvironment::with_heap_region)
    /// can move the heap after the process built its PEB, and a stale
    /// `ProcessHeap` is worse than none: the guest would `HeapFree` into a
    /// region no allocator owns. `FunctionExecutor::install_windows_environment`
    /// re-publishes the heap's real handle through this at install time, so the
    /// two statements of where the heap is cannot drift.
    pub fn with_process_heap(mut self, handle: u64) -> Self {
        self.process_heap = handle;
        self
    }

    /// `BitField`, byte 3 of the PEB.
    ///
    /// Only `IsImageDynamicallyRelocated` (bit 2) has a true answer here — the
    /// loader knows whether it applied base relocations. Every other bit is
    /// clear because it is *false* rather than because it is unknown:
    ///
    /// - `ImageUsesLargePages` — nothing here maps large pages.
    /// - `IsProtectedProcess`, `IsProtectedProcessLight` — there is no
    ///   protected-process signing level in an emulator.
    /// - `SkipPatchingUser32Forwarders` — no `user32` is loaded to patch.
    /// - `IsPackagedProcess`, `IsAppContainer` — there is no package identity
    ///   and no app container.
    /// - `IsLongPathAwareProcess` — that opt-in comes from a manifest, and
    ///   Stage 5 parses no manifest, so the guest is exactly as long-path-aware
    ///   as an unmanifested process: not.
    fn bit_field(&self) -> u64 {
        const IS_IMAGE_DYNAMICALLY_RELOCATED: u64 = 0x04;
        if self.dynamically_relocated {
            IS_IMAGE_DYNAMICALLY_RELOCATED
        } else {
            0
        }
    }

    /// Every span this layer fills in, ascending by offset and never
    /// overlapping.
    ///
    /// This is the whole of what is modelled: `rdex/src/peb.rs`'s tests assert
    /// that the complement of this list covers the rest of the page, so a field
    /// is either here with a reason or refused by name. There is no third
    /// state, and "reads back as a plausible zero" is not one of them.
    pub fn modelled_fields(&self) -> Vec<ModelledField> {
        let o = offsets_for(self.architecture)
            .expect("the architecture was validated when this PEB was constructed");
        let mut fields = vec![
            ModelledField {
                offset: o.inherited_address_space,
                width: 1,
                // Zero because it is true: nothing created this process by
                // inheriting an address space, because nothing created it.
                name: "InheritedAddressSpace",
                value: 0,
            },
            ModelledField {
                offset: o.read_image_file_exec_options,
                width: 1,
                // Zero because it is true: there is no registry here, so no
                // Image File Execution Options key was ever consulted.
                name: "ReadImageFileExecOptions",
                value: 0,
            },
            ModelledField {
                offset: o.being_debugged,
                width: 1,
                name: "BeingDebugged",
                value: 0,
            },
            ModelledField {
                offset: o.bit_field,
                width: 1,
                name: "BitField",
                value: self.bit_field(),
            },
            ModelledField {
                offset: o.image_base_address,
                width: o.pointer,
                name: "ImageBaseAddress",
                value: self.image_base,
            },
            ModelledField {
                offset: o.process_heap,
                width: o.pointer,
                name: "ProcessHeap",
                value: self.process_heap,
            },
            ModelledField {
                offset: o.number_of_processors,
                width: 4,
                name: "NumberOfProcessors",
                value: u64::from(self.number_of_processors),
            },
            ModelledField {
                offset: o.nt_global_flag,
                width: 4,
                name: "NtGlobalFlag",
                value: 0,
            },
        ];
        fields.sort_by_key(|field| field.offset);
        fields
    }

    /// Write the modelled fields into `memory`, which must already have the
    /// PEB's page mapped writable.
    ///
    /// Nothing else is written. A freshly mapped region is zeroed and every
    /// unmodelled byte stays that way, which is what
    /// [`refuse_read`](Self::refuse_read) keys off.
    pub fn write_into<M: MemoryTrait<PS>, const PS: u64>(&self, memory: &mut M) -> Result<()> {
        for field in self.modelled_fields() {
            self.write_field(memory, &field)?;
        }
        Ok(())
    }

    /// Re-write just `ProcessHeap`, for the install-time republish described on
    /// [`with_process_heap`](Self::with_process_heap).
    pub fn write_process_heap<M: MemoryTrait<PS>, const PS: u64>(
        &self,
        memory: &mut M,
        handle: u64,
    ) -> Result<()> {
        let o = offsets_for(self.architecture)?;
        let field = ModelledField {
            offset: o.process_heap,
            width: o.pointer,
            name: "ProcessHeap",
            value: handle,
        };
        self.write_field(memory, &field)
    }

    fn write_field<M: MemoryTrait<PS>, const PS: u64>(
        &self,
        memory: &mut M,
        field: &ModelledField,
    ) -> Result<()> {
        let at = self.base + field.offset;
        match field.width {
            1 => memory.write_u8(at, field.value as u8)?,
            4 => memory.write_u32(at, field.value as u32)?,
            8 => memory.write_u64(at, field.value)?,
            other => bail!(
                "PEB.{} is {other} bytes wide, which this writer has no store for",
                field.name
            ),
        }
        Ok(())
    }

    /// The name of the PEB field at `offset`, if this layer knows one.
    ///
    /// A name here is *not* a claim that the field is modelled — the whole
    /// point of the table is that a refusal can say `PEB.Ldr` instead of
    /// `PEB+0x18`. An offset past the end of a real PEB, or one inside a field
    /// nothing has named, answers `None` and prints as a displacement.
    pub fn field_name(&self, offset: u64) -> Option<&'static str> {
        let o = offsets_for(self.architecture).ok()?;
        // The largest named offset at or below `offset`, so a read of the
        // middle of `ProcessParameters` still names `ProcessParameters`.
        o.names
            .iter()
            .filter(|(candidate, _)| *candidate <= offset)
            .max_by_key(|(candidate, _)| *candidate)
            .map(|(_, name)| *name)
    }

    /// Whether `[address, address + size)` touches this PEB at all.
    pub fn contains(&self, address: u64, size: usize) -> bool {
        let end = address.saturating_add(size as u64);
        size != 0 && address < self.end() && end > self.base
    }

    /// Compatibility query for callers with only a byte reader. This uses
    /// a nonzero byte anywhere in the containing field as a heuristic: it
    /// cannot distinguish a stored zero from an untouched zero, or prove the
    /// remaining bytes of a partially written field. For exact answers use
    /// [`Self::refuse_read_with_provenance`]. The executor uses the exact path.
    pub fn refuse_read(
        &self,
        address: u64,
        size: usize,
        read_byte: impl FnMut(u64) -> Option<u8>,
    ) -> Option<String> {
        self.read_refusal(address, size, read_byte)
            .map(|(_, message)| message)
    }

    /// Refuse the first requested byte in the synthetic page which is neither
    /// modelled nor supplied by a committed write. Bytes outside the page are
    /// not judged here. The predicate receives absolute guest addresses.
    pub fn refuse_read_with_provenance(
        &self,
        address: u64,
        size: usize,
        supplied: impl FnMut(u64) -> bool,
    ) -> Option<String> {
        self.unavailable_byte(address, size, supplied)
            .map(|offset| self.refusal_message(offset))
    }

    pub(crate) fn unavailable_byte(
        &self,
        address: u64,
        size: usize,
        mut supplied: impl FnMut(u64) -> bool,
    ) -> Option<u64> {
        if !self.contains(address, size) {
            return None;
        }
        let fields = self.modelled_fields();
        let mut offset = address.max(self.base) - self.base;
        let end = address.saturating_add(size as u64).min(self.end()) - self.base;
        while offset < end {
            if let Some(f) = fields
                .iter()
                .find(|f| f.offset <= offset && offset < f.end())
            {
                offset = f.end();
            } else if supplied(self.base + offset) {
                offset += 1;
            } else {
                return Some(offset);
            }
        }
        None
    }

    pub(crate) fn refusal_at(&self, offset: u64) -> (String, String) {
        let field = self
            .field_name(offset)
            .map(|name| format!("PEB.{name}"))
            .unwrap_or_else(|| format!("PEB+{offset:#x}"));
        (field, self.refusal_message(offset))
    }

    /// The field and the existing diagnostic, without parsing the diagnostic.
    pub(crate) fn read_refusal(
        &self,
        address: u64,
        size: usize,
        mut read_byte: impl FnMut(u64) -> Option<u8>,
    ) -> Option<(String, String)> {
        if !self.contains(address, size) {
            return None;
        }
        let start = address.max(self.base);
        let end = address.saturating_add(size as u64).min(self.end());

        let modelled = self.modelled_fields();
        let mut offset = start - self.base;
        let last = end - self.base;
        while offset < last {
            if let Some(field) = modelled
                .iter()
                .find(|field| offset >= field.offset && offset < field.end())
            {
                offset = field.end();
                continue;
            }
            // Not modelled. The question is whether answering it would hand the
            // guest a zero *this layer* made up, and that is a question about
            // the whole field rather than about one byte: a guest that stored a
            // pointer leaves most of it non-zero and the rest of it zero, and
            // refusing the tail bytes of its own write would be nonsense.
            let (field_start, field_end) = self.field_span(offset);
            let untouched = (field_start..field_end).all(|at| {
                read_byte(self.base + at)
                    .map(|byte| byte == 0)
                    .unwrap_or(true)
            });
            if untouched {
                return Some(self.refusal_at(offset));
            }
            offset = field_end;
        }
        None
    }

    /// The `[start, end)` the field containing `offset` occupies, taken from
    /// the name table: from the named offset at or below it to the next named
    /// one, or to the end of the page.
    ///
    /// This is what makes "has the guest written this field?" a question about
    /// a field rather than about a byte. It is approximate at the boundaries
    /// where two adjacent fields share a name-table gap, and approximate in the
    /// direction that matters: a span that is too *wide* can only let a read
    /// through, never refuse one that should have been answered.
    fn field_span(&self, offset: u64) -> (u64, u64) {
        let Ok(o) = offsets_for(self.architecture) else {
            return (offset, offset + 1);
        };
        let start = o
            .names
            .iter()
            .map(|(candidate, _)| *candidate)
            .filter(|candidate| *candidate <= offset)
            .max()
            .unwrap_or(0);
        let end = o
            .names
            .iter()
            .map(|(candidate, _)| *candidate)
            .filter(|candidate| *candidate > offset)
            .min()
            .unwrap_or(SYNTHETIC_PEB_SIZE);
        (start, end.min(SYNTHETIC_PEB_SIZE))
    }

    fn refusal_message(&self, offset: u64) -> String {
        let what = match self.field_name(offset) {
            Some(name) => format!("PEB.{name} (PEB+{offset:#x})"),
            None => format!("PEB+{offset:#x}, which is past every field this layer names"),
        };
        // The loader list is the one refusal that is a *decision* rather than
        // an absence — rdex has a module list and could have built a
        // `PEB_LDR_DATA` out of it — so its message carries the argument.
        let ldr = offsets_for(self.architecture)
            .map(|o| o.ldr)
            .unwrap_or(u64::MAX);
        if offset == ldr {
            return format!(
                "the guest read {what} out of the PEB rdex synthesised for this PE image. The \
                 loader list is refused on purpose rather than missing by accident: Stage 5 loads \
                 no dependent DLL, so a synthetic PEB_LDR_DATA here would list exactly one module \
                 and no ntdll, and a guest that walked it would take a path no real process \
                 takes, silently. Run the same function from a minidump if you need a real loader \
                 list; see rdex/src/peb.rs for the measurement behind this choice"
            );
        }

        // The list is generated rather than written out, so it cannot drift
        // from what is actually modelled — a refusal that named a field it does
        // not in fact answer would be a small lie in an error message whose
        // whole job is to be trusted.
        let modelled = self
            .modelled_fields()
            .iter()
            .map(|field| field.name)
            .collect::<Vec<_>>()
            .join(", ");
        format!(
            "the guest read {what} out of the PEB rdex synthesised for this PE image, and that \
             field is not modelled. Answering with the mapped zero is the failure this refusal \
             exists to prevent: a guest that branches on an invented zero produces a confident \
             wrong answer with nothing pointing at the cause. Modelled fields are: {modelled}. \
             See rdex/src/peb.rs for why this one is not, and run the same function from a \
             minidump if you need the process's real value"
        )
    }
}

// ===========================================================================
// PEB.Ldr: the loader's three module lists, read out of a dump — wave 6
// task 8, VectRE item 20
// ===========================================================================

/// One of the three lists `PEB_LDR_DATA` heads.
///
/// Every loaded module is linked into all three, each through its own
/// `LIST_ENTRY` inside the `LDR_DATA_TABLE_ENTRY` — **except the process's
/// own image, which is never in `InInitializationOrder`** (it is not a DLL
/// the loader initialises; measured on this host by
/// `tests/hidden_modules_test.rs`, 2026-09-21). An entry some list lacks
/// and the others have is what an anti-dump routine leaves after unlinking a
/// module from the list a tool walks (usually `InLoadOrder`, the one
/// `EnumProcessModules` and `dbghelp` read).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum LdrList {
    /// `InLoadOrderModuleList`, linked through `InLoadOrderLinks`.
    InLoadOrder,
    /// `InMemoryOrderModuleList`, linked through `InMemoryOrderLinks`.
    InMemoryOrder,
    /// `InInitializationOrderModuleList`, linked through
    /// `InInitializationOrderLinks`.
    InInitializationOrder,
}

impl LdrList {
    /// The three, in `PEB_LDR_DATA`'s order.
    pub const ALL: [LdrList; 3] = [
        LdrList::InLoadOrder,
        LdrList::InMemoryOrder,
        LdrList::InInitializationOrder,
    ];

    /// `(offset of the list head in PEB_LDR_DATA, offset of the links in
    /// LDR_DATA_TABLE_ENTRY)` at one pointer width. The links are the
    /// entry's first three `LIST_ENTRY`s, in this order, at both widths.
    fn offsets(self, pointer: u64) -> (u64, u64) {
        let list_entry = 2 * pointer;
        // PEB_LDR_DATA: ULONG Length; BOOLEAN Initialized; PVOID SsHandle;
        // then the three heads — 0x10 on x64, 0x0C on x86.
        let first_head = if pointer == 8 { 0x10 } else { 0x0C };
        let index = match self {
            LdrList::InLoadOrder => 0,
            LdrList::InMemoryOrder => 1,
            LdrList::InInitializationOrder => 2,
        };
        (first_head + index * list_entry, index * list_entry)
    }
}

/// One `LDR_DATA_TABLE_ENTRY`, as far as a hidden-module check needs it.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct LdrEntry {
    /// The entry's own address (the start of the structure, not of the
    /// links it was reached through).
    pub entry: u64,
    /// `DllBase`.
    pub base: u64,
    /// `SizeOfImage`.
    pub size: u64,
    /// `BaseDllName`: the file name.
    pub name: String,
    /// `FullDllName`: the path the loader recorded.
    pub full_name: String,
    /// `Flags`, the `ULONG` right after `BaseDllName` (x64 `+0x68`, x86
    /// `+0x34`). See [`LDR_FLAG_PROCESS_ATTACH_CALLED`] and
    /// [`LDR_FLAG_SHIM_DLL`] for the bits interpreted by readers.
    pub flags: u32,
}

/// `LDR_DATA_TABLE_ENTRY.Flags` bit 8 (`ShimDll` in the public symbols):
/// the loader marks its shim engine and the shim DLLs it loads with it.
/// It is not bit 11 (`ShimEngineCalloutSent`), which reports a notification
/// and does not identify a shim module.
///
/// Read from x64 and x86 ntdll PDB type records on 2026-11-08. Independently
/// checked against the loader: `LdrpInitShimEngine` sets this bit on its
/// engine's entry before storing its `DllBase` in `g_pShimEngineModule`;
/// `LdrpLoadShimEngine` sets the same bit on shim DLL entries. The rebuild
/// uses captured entry bytes, never a filename or a fixed target RVA.
pub const LDR_FLAG_SHIM_DLL: u32 = 0x100;

/// `LDR_DATA_TABLE_ENTRY.Flags` bit 19 (`ProcessAttachCalled` in the public
/// symbols): set once the loader has run the image's initialisation. An
/// entry without it is one the loader has not initialised — never, or not
/// yet — and such an entry is not expected in `InInitializationOrder`.
///
/// **Measured on this host** (x64, Windows 11) in processes that walked
/// their own `PEB.Ldr`:
///
/// - 2026-09-21: `msimg32.dll`, `winhttp.dll`, `dbghelp.dll` loaded with
///   `DONT_RESOLVE_DLL_REFERENCES` are `0x0020a2c0` (bit clear), in
///   `InLoadOrder` and `InMemoryOrder`, not in `InInitializationOrder`; a
///   normally loaded `version.dll` is `0x0028a2cc` (bit set), in all three.
/// - 2026-09-22, **a module caught mid-load** (review N5): read from inside
///   its own `LdrRegisterDllNotification` "loaded" callback, `version.dll`,
///   `msvcrt.dll` and the other DLLs of that load are `0x0020a2c4` — bit 19
///   clear, `ImageDll` (`0x4`) **set**, `LoadInProgress` (`0x1000`) **clear**
///   — and not yet in `InInitializationOrder`; after `LoadLibraryW` returns,
///   `version.dll` is `0x0028a2cc`, in all three lists. So neither `0x4`
///   (the round-1 rule, which missed this case) nor `0x1000` (the review's
///   candidate) separates a module the loader has not initialised; this bit
///   does, in both shapes.
///
/// The residuals, both for the `InInitializationOrder` evidence alone:
///
/// - `ntdll.dll` (`0x0020a2c4`) and the process image (`0x000022cc`) never
///   have the bit, so an unlink of either from that list alone is not
///   reported (the image is exempt by rule anyway).
/// - an anti-dump routine that clears `0x80000` while it unlinks an
///   initialised module from that list makes the module look like one the
///   loader never initialised, and that unlink is not reported either.
///
/// An unlink from `InLoadOrder` or `InMemoryOrder` is still reported in
/// every case: the exemption applies to `InInitializationOrder` only. The x86
/// offset is the x64 layout's rule (the field after `BaseDllName`) applied
/// to the 32-bit structure, not a separate measurement.
pub const LDR_FLAG_PROCESS_ATTACH_CALLED: u32 = 0x8_0000;

/// `PEB.Ldr` read out of the PEB at `peb`: the address of `PEB_LDR_DATA`.
/// Zero is refused by name — a PEB whose loader data is not yet set up, or
/// one this crate synthesised.
pub fn ldr_pointer(
    memory: &dyn MemoryTrait,
    peb: u64,
    architecture: ProcessArchitecture,
) -> Result<u64> {
    let offsets = offsets_for(architecture)?;
    let at = peb.checked_add(offsets.ldr).ok_or_else(|| {
        anyhow!("the PEB at {peb:#x} is too close to the end of the address space to hold Ldr")
    })?;
    let ldr = read_pointer(memory, at, offsets.pointer)
        .with_context(|| format!("reading PEB.Ldr at {at:#x} (PEB {peb:#x})"))?;
    if ldr == 0 {
        bail!("PEB.Ldr at {at:#x} (PEB {peb:#x}) is zero: this PEB has no loader data");
    }
    Ok(ldr)
}

/// `PEB.ImageBaseAddress` read out of the PEB at `peb`: the process image's
/// base, the one module the loader never links into
/// `InInitializationOrderModuleList`.
pub fn peb_image_base_address(
    memory: &dyn MemoryTrait,
    peb: u64,
    architecture: ProcessArchitecture,
) -> Result<u64> {
    let offsets = offsets_for(architecture)?;
    let at = peb.checked_add(offsets.image_base_address).ok_or_else(|| {
        anyhow!("the PEB at {peb:#x} is too close to the end of the address space to hold ImageBaseAddress")
    })?;
    read_pointer(memory, at, offsets.pointer)
        .with_context(|| format!("reading PEB.ImageBaseAddress at {at:#x} (PEB {peb:#x})"))
}

/// Walk one of `PEB_LDR_DATA`'s lists out of `memory`, head to head, and
/// return its entries in list order.
///
/// **Cycle-safe and bounded.** A `Flink` that returns to an entry already
/// visited without passing the head is refused naming both addresses, and
/// more than [`MAX_LDR_ENTRIES`](crate::limits::MAX_LDR_ENTRIES) entries is
/// refused naming the ceiling — the two shapes a list takes when an
/// anti-dump routine has rewritten it or a dump captured half of it. Every
/// read is `checked_*`; a `Flink` the dump did not capture is an error
/// naming the address, never a shorter list. Each `Blink` is held to the
/// entry it came from, so a list whose back-links disagree with its
/// forward links is refused rather than trusted in one direction.
pub fn walk_ldr_list(
    memory: &dyn MemoryTrait,
    ldr: u64,
    architecture: ProcessArchitecture,
    list: LdrList,
) -> Result<Vec<LdrEntry>> {
    use crate::limits::MAX_LDR_ENTRIES;
    let pointer = offsets_for(architecture)?.pointer;
    let (head_offset, links_offset) = list.offsets(pointer);
    let head = ldr
        .checked_add(head_offset)
        .ok_or_else(|| anyhow!("PEB_LDR_DATA at {ldr:#x}: the {list:?} head is not an address"))?;
    let mut visited = std::collections::HashSet::new();
    let mut entries = Vec::new();
    let mut previous = head;
    let mut link = read_pointer(memory, head, pointer)
        .with_context(|| format!("reading the {list:?} list head's Flink at {head:#x}"))?;
    while link != head {
        if entries.len() == MAX_LDR_ENTRIES {
            bail!(
                "the {list:?} list at {head:#x} has more than MAX_LDR_ENTRIES ({MAX_LDR_ENTRIES}) entries without returning to its head"
            );
        }
        if !visited.insert(link) {
            bail!(
                "the {list:?} list at {head:#x} loops: the link at {link:#x} is reached a second time without passing the head"
            );
        }
        let blink_at = link
            .checked_add(pointer)
            .ok_or_else(|| anyhow!("the {list:?} link at {link:#x} is not an address"))?;
        let blink = read_pointer(memory, blink_at, pointer)
            .with_context(|| format!("reading the {list:?} Blink at {blink_at:#x}"))?;
        if blink != previous {
            bail!(
                "the {list:?} list at {head:#x} is inconsistent: the link at {link:#x} was reached from {previous:#x} but its Blink names {blink:#x}"
            );
        }
        let entry = link.checked_sub(links_offset).ok_or_else(|| {
            anyhow!("the {list:?} link at {link:#x} is below its own entry's offset")
        })?;
        entries.push(read_ldr_entry(memory, entry, pointer)?);
        previous = link;
        link = read_pointer(memory, link, pointer)
            .with_context(|| format!("reading the {list:?} Flink at {link:#x}"))?;
    }
    Ok(entries)
}

/// The fields of the `LDR_DATA_TABLE_ENTRY` at `entry` that [`LdrEntry`]
/// carries: `DllBase` after the three `LIST_ENTRY`s, `SizeOfImage` after
/// `EntryPoint`, then `FullDllName` and `BaseDllName`.
fn read_ldr_entry(memory: &dyn MemoryTrait, entry: u64, pointer: u64) -> Result<LdrEntry> {
    let field = |offset: u64| {
        entry.checked_add(offset).ok_or_else(|| {
            anyhow!("LDR_DATA_TABLE_ENTRY at {entry:#x}: +{offset:#x} is not an address")
        })
    };
    let dll_base = 6 * pointer;
    let size_of_image = dll_base + 2 * pointer;
    // SizeOfImage is a ULONG, padded to the pointer width before the first
    // UNICODE_STRING on x64 (0x40 → 0x48) and not on x86 (0x20 → 0x24).
    let full_name = size_of_image + pointer;
    let unicode_string = 2 * pointer;
    let base = read_pointer(memory, field(dll_base)?, pointer)
        .with_context(|| format!("reading DllBase of the LDR entry at {entry:#x}"))?;
    let size = memory
        .read_u32(field(size_of_image)?)
        .map_err(|error| anyhow!("{error}"))
        .with_context(|| format!("reading SizeOfImage of the LDR entry at {entry:#x}"))?;
    let full_name = read_unicode_string(memory, field(full_name)?, pointer)
        .with_context(|| format!("reading FullDllName of the LDR entry at {entry:#x}"))?;
    let name = read_unicode_string(
        memory,
        field(size_of_image + pointer + unicode_string)?,
        pointer,
    )
    .with_context(|| format!("reading BaseDllName of the LDR entry at {entry:#x}"))?;
    // Flags: the ULONG after BaseDllName (x64 0x58 + 0x10, x86 0x2C + 8).
    let flags_at = size_of_image + pointer + 2 * unicode_string;
    let flags = memory
        .read_u32(field(flags_at)?)
        .map_err(|error| anyhow!("{error}"))
        .with_context(|| format!("reading Flags of the LDR entry at {entry:#x}"))?;
    Ok(LdrEntry {
        entry,
        base,
        size: u64::from(size),
        name,
        full_name,
        flags,
    })
}

/// A `UNICODE_STRING` at `at`: `Length` (bytes) and the `Buffer` pointer
/// after its padding. A `Length` above
/// [`MAX_LDR_NAME_BYTES`](crate::limits::MAX_LDR_NAME_BYTES) or odd is
/// refused; a zero `Length` is the empty string.
fn read_unicode_string(memory: &dyn MemoryTrait, at: u64, pointer: u64) -> Result<String> {
    use crate::limits::MAX_LDR_NAME_BYTES;
    let length = memory.read_u16(at).map_err(|error| anyhow!("{error}"))? as usize;
    if length == 0 {
        return Ok(String::new());
    }
    if length > MAX_LDR_NAME_BYTES || !length.is_multiple_of(2) {
        bail!(
            "a UNICODE_STRING at {at:#x} declares Length {length}, which is odd or above MAX_LDR_NAME_BYTES ({MAX_LDR_NAME_BYTES})"
        );
    }
    let buffer_at = at
        .checked_add(pointer)
        .ok_or_else(|| anyhow!("the UNICODE_STRING at {at:#x} has no Buffer address"))?;
    let buffer = read_pointer(memory, buffer_at, pointer)?;
    let mut bytes = vec![0u8; length];
    memory
        .read(buffer, &mut bytes)
        .map_err(|error| anyhow!("{error}"))
        .with_context(|| format!("reading {length} bytes of name at {buffer:#x}"))?;
    let units: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u16::from_le_bytes(*pair))
        .collect();
    String::from_utf16(&units)
        .map_err(|_| anyhow!("the name at {buffer:#x} holds an unpaired UTF-16 surrogate"))
}

/// A pointer-width read, zero-extended.
fn read_pointer(memory: &dyn MemoryTrait, at: u64, pointer: u64) -> Result<u64> {
    match pointer {
        8 => memory.read_u64(at).map_err(|error| anyhow!("{error}")),
        _ => memory
            .read_u32(at)
            .map(u64::from)
            .map_err(|error| anyhow!("{error}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use remu64::Permission;
    use remu64::memory::OwnedMemory;

    const BASE: u64 = 0x0000_7FFD_0010_0000;
    const IMAGE_BASE: u64 = 0x0001_4000_0000;
    const HEAP: u64 = 0x0000_7FFC_0000_0000;

    fn peb(architecture: ProcessArchitecture) -> SyntheticPeb {
        SyntheticPeb::new(architecture, BASE, IMAGE_BASE, HEAP, false).unwrap()
    }

    type Memory = OwnedMemory<{ remu64::DEFAULT_PAGE_SIZE }>;

    fn mapped(peb: &SyntheticPeb) -> Memory {
        let mut memory = Memory::new();
        memory
            .map(
                peb.base(),
                peb.size() as usize,
                Permission::READ | Permission::WRITE,
            )
            .unwrap();
        peb.write_into(&mut memory).unwrap();
        memory
    }

    /// The zero-cap ratchet: **every** byte of the mapped PEB is either a
    /// modelled field with a reason or a refusal that names it. There is no
    /// third bucket, and in particular there is no "reads back as a plausible
    /// zero" bucket — which is the thing this whole module exists to remove.
    #[test]
    fn every_byte_of_the_peb_is_either_modelled_or_refused_by_name() {
        for architecture in [ProcessArchitecture::X64, ProcessArchitecture::X86] {
            let peb = peb(architecture);
            let memory = mapped(&peb);
            let read = |at: u64| memory.read_u8(at).ok();

            let modelled = peb.modelled_fields();
            let mut unaccounted = Vec::new();
            for offset in 0..peb.size() {
                let inside = modelled
                    .iter()
                    .any(|field| offset >= field.offset && offset < field.end());
                let refused = peb.refuse_read(peb.base() + offset, 1, read).is_some();
                if inside == refused {
                    // Either both (impossible) or neither (a silent zero).
                    unaccounted.push(offset);
                }
            }
            assert!(
                unaccounted.is_empty(),
                "{architecture:?}: {} PEB offsets are neither modelled nor refused, starting at \
                 {:#x} — every one of them would answer a guest with an invented zero",
                unaccounted.len(),
                unaccounted[0]
            );
        }
    }

    /// The floor ratchet: the head of the measured ranking is modelled. If a
    /// later change drops one of these, this fails naming it.
    #[test]
    fn the_measured_head_of_the_field_ranking_is_modelled_at_both_widths() {
        // `remu64-coverage --peb`, 2026-09-06: the fields reached by the most
        // binaries in the 101-binary sample that this layer can answer
        // honestly. `ProcessParameters` and `Ldr` are deliberately absent —
        // they rank high and are refused, which is the module doc's argument.
        const REQUIRED: [&str; 8] = [
            "InheritedAddressSpace",
            "ReadImageFileExecOptions",
            "BeingDebugged",
            "BitField",
            "ImageBaseAddress",
            "ProcessHeap",
            "NumberOfProcessors",
            "NtGlobalFlag",
        ];
        for architecture in [ProcessArchitecture::X64, ProcessArchitecture::X86] {
            let modelled = peb(architecture).modelled_fields();
            assert!(
                modelled.len() >= REQUIRED.len(),
                "{architecture:?}: the modelled set shrank below the measured floor"
            );
            for required in REQUIRED {
                assert!(
                    modelled.iter().any(|field| field.name == required),
                    "{architecture:?}: PEB.{required} is in the measured head and is not modelled"
                );
            }
        }
    }

    /// The offsets are the architecture's, not one width's applied to both.
    /// This is the bug X8 names in advance: a PEB pointer written at the x64
    /// offset in a 32-bit TEB, or a field read at the wrong one.
    #[test]
    fn the_field_offsets_are_the_ones_each_architecture_uses() {
        let find = |architecture, name: &str| -> ModelledField {
            *peb(architecture)
                .modelled_fields()
                .iter()
                .find(|field| field.name == name)
                .unwrap_or_else(|| panic!("{name} is modelled"))
        };
        let image64 = find(ProcessArchitecture::X64, "ImageBaseAddress");
        assert_eq!((image64.offset, image64.width), (0x10, 8));
        let image32 = find(ProcessArchitecture::X86, "ImageBaseAddress");
        assert_eq!((image32.offset, image32.width), (0x08, 4));
        let heap64 = find(ProcessArchitecture::X64, "ProcessHeap");
        assert_eq!((heap64.offset, heap64.width), (0x30, 8));
        let heap32 = find(ProcessArchitecture::X86, "ProcessHeap");
        assert_eq!((heap32.offset, heap32.width), (0x18, 4));
        let flag64 = find(ProcessArchitecture::X64, "NtGlobalFlag");
        assert_eq!(flag64.offset, 0xBC);
        let flag32 = find(ProcessArchitecture::X86, "NtGlobalFlag");
        assert_eq!(flag32.offset, 0x68);
    }

    #[test]
    fn the_modelled_fields_are_written_where_a_guest_looks_for_them() {
        let peb = peb(ProcessArchitecture::X64);
        let memory = mapped(&peb);
        assert_eq!(memory.read_u64(BASE + 0x10).unwrap(), IMAGE_BASE);
        assert_eq!(memory.read_u64(BASE + 0x30).unwrap(), HEAP);
        assert_eq!(memory.read_u8(BASE + 0x02).unwrap(), 0);
        assert_eq!(memory.read_u32(BASE + 0xBC).unwrap(), 0);
        assert_eq!(memory.read_u32(BASE + 0xB8).unwrap(), 1);
    }

    /// A 32-bit PEB's pointers are four bytes, and writing eight would run into
    /// the next field. The check that matters is that the *neighbour* survives.
    #[test]
    fn a_32_bit_pointer_field_is_four_bytes_and_does_not_reach_its_neighbour() {
        let peb = SyntheticPeb::new(
            ProcessArchitecture::X86,
            0x7030_0000,
            0x0040_0000,
            0x7000_0000,
            false,
        )
        .unwrap();
        let mut memory = Memory::new();
        memory
            .map(
                peb.base(),
                peb.size() as usize,
                Permission::READ | Permission::WRITE,
            )
            .unwrap();
        // Poison `Ldr` at 0x0C, which an 8-byte store at 0x08 would erase.
        memory.write_u32(peb.base() + 0x0C, 0xDEAD_BEEF).unwrap();
        peb.write_into(&mut memory).unwrap();
        assert_eq!(
            memory.read_u32(peb.base() + 0x0C).unwrap(),
            0xDEAD_BEEF,
            "ImageBaseAddress is a 4-byte field in a 32-bit PEB; an 8-byte store would have \
             overwritten Ldr, which is the silent-neighbour-clobber X6 names for import thunks"
        );
    }

    #[test]
    fn a_read_of_a_modelled_field_is_not_refused() {
        let peb = peb(ProcessArchitecture::X64);
        let memory = mapped(&peb);
        let read = |at: u64| memory.read_u8(at).ok();
        assert!(peb.refuse_read(BASE + 0x10, 8, read).is_none());
        assert!(peb.refuse_read(BASE + 0x30, 8, read).is_none());
        // `BeingDebugged` is modelled *and* zero, and must not be refused for
        // being zero: its zero is a decision, not an absence.
        assert!(peb.refuse_read(BASE + 0x02, 1, read).is_none());
        assert!(peb.refuse_read(BASE + 0xBC, 4, read).is_none());
    }

    /// The two fields the module doc argues *against* modelling, at both
    /// widths, read off `PebOffsets` rather than hard-coded so the 32-bit case
    /// is checked at its own offsets rather than at the 64-bit ones.
    #[test]
    fn a_read_of_an_unmodelled_field_is_refused_and_names_it() {
        for architecture in [ProcessArchitecture::X64, ProcessArchitecture::X86] {
            let peb = peb(architecture);
            let memory = mapped(&peb);
            let read = |at: u64| memory.read_u8(at).ok();
            let offsets = offsets_for(architecture).unwrap();

            let message = peb
                .refuse_read(BASE + offsets.ldr, offsets.pointer as usize, read)
                .unwrap_or_else(|| panic!("{architecture:?}: PEB.Ldr is not modelled"));
            assert!(
                message.contains("PEB.Ldr"),
                "the refusal must name the field, but said: {message}"
            );

            let process_parameters = offsets.ldr + offsets.pointer;
            let message = peb
                .refuse_read(BASE + process_parameters, offsets.pointer as usize, read)
                .unwrap_or_else(|| panic!("{architecture:?}: ProcessParameters is not modelled"));
            assert!(message.contains("ProcessParameters"), "{message}");
        }
    }

    /// The one thing that makes the refusal safe to leave on: a field the guest
    /// itself wrote is the guest's value, not an invented zero.
    #[test]
    fn a_field_the_guest_wrote_reads_back_instead_of_being_refused() {
        let peb = peb(ProcessArchitecture::X64);
        let mut memory = mapped(&peb);
        memory.write_u64(BASE + 0x18, 0x1234).unwrap();
        let read = |at: u64| memory.read_u8(at).ok();
        assert!(
            peb.refuse_read(BASE + 0x18, 8, read).is_none(),
            "the guest put that value there; answering it invents nothing"
        );
    }

    /// A read outside the PEB is never this module's business, however close it
    /// lands.
    #[test]
    fn a_read_that_does_not_touch_the_peb_is_left_alone() {
        let peb = peb(ProcessArchitecture::X64);
        let memory = mapped(&peb);
        let read = |at: u64| memory.read_u8(at).ok();
        assert!(peb.refuse_read(BASE - 8, 8, read).is_none());
        assert!(peb.refuse_read(peb.end(), 8, read).is_none());
        assert!(
            peb.refuse_read(BASE - 1, 8, read).is_some(),
            "a read that straddles into the PEB does touch it"
        );
    }

    /// `IsImageDynamicallyRelocated` is the one `BitField` bit with a real
    /// answer, and it has to follow the image rather than a default.
    #[test]
    fn the_bit_field_records_whether_the_image_was_relocated() {
        let at_preferred =
            SyntheticPeb::new(ProcessArchitecture::X64, BASE, IMAGE_BASE, HEAP, false).unwrap();
        let relocated =
            SyntheticPeb::new(ProcessArchitecture::X64, BASE, IMAGE_BASE, HEAP, true).unwrap();
        let bit = |peb: &SyntheticPeb| {
            peb.modelled_fields()
                .iter()
                .find(|field| field.name == "BitField")
                .unwrap()
                .value
        };
        assert_eq!(bit(&at_preferred), 0);
        assert_eq!(bit(&relocated), 0x04);
    }

    /// `PEB.ProcessHeap` and `GetProcessHeap` must be one number. This is the
    /// republish path that keeps them so when the heap moves.
    #[test]
    fn republishing_the_process_heap_moves_the_field_and_nothing_else() {
        let peb = peb(ProcessArchitecture::X64);
        let mut memory = mapped(&peb);
        peb.write_process_heap(&mut memory, 0x0000_7FFB_0000_0000)
            .unwrap();
        assert_eq!(memory.read_u64(BASE + 0x30).unwrap(), 0x0000_7FFB_0000_0000);
        assert_eq!(
            memory.read_u64(BASE + 0x10).unwrap(),
            IMAGE_BASE,
            "republishing the heap must not disturb another field"
        );
    }

    #[test]
    fn a_peb_base_that_is_not_page_aligned_is_refused_where_it_is_chosen() {
        let error = SyntheticPeb::new(ProcessArchitecture::X64, BASE + 1, IMAGE_BASE, HEAP, false)
            .expect_err("MemoryTrait::map asserts alignment rather than reporting it");
        assert!(error.to_string().contains("page-aligned"), "{error}");
    }

    #[test]
    fn there_is_no_peb_layout_for_an_architecture_this_emulator_cannot_execute() {
        let error = SyntheticPeb::new(ProcessArchitecture::Arm64, BASE, IMAGE_BASE, HEAP, false)
            .expect_err("rdex does not emulate ARM64");
        assert!(
            error.to_string().to_lowercase().contains("arm64"),
            "{error}"
        );
    }

    /// The x64 half of [`teb_link`] has to be the same offsets the rest of the
    /// crate already reads the TEB at, or there are two statements of where the
    /// PEB pointer lives and one day they disagree.
    #[test]
    fn the_x64_teb_link_is_the_one_the_rest_of_the_crate_already_uses() {
        let link = teb_link(ProcessArchitecture::X64).unwrap();
        let layout = crate::winapi::TebLayout::for_architecture(ProcessArchitecture::X64).unwrap();
        assert_eq!(link.peb_pointer, layout.peb(0));
        assert_eq!(link.self_pointer, layout.self_pointer(0));
        assert_eq!(link.pointer_width, 8);
    }

    /// The whole of X8's architecture-awareness in one assertion: the two
    /// widths do not put the PEB pointer in the same place, and writing the x64
    /// offset into a 32-bit TEB would land on `ThreadLocalStoragePointer`.
    #[test]
    fn the_peb_pointer_is_at_a_different_teb_offset_at_each_width() {
        let wide = teb_link(ProcessArchitecture::X64).unwrap();
        let narrow = teb_link(ProcessArchitecture::X86).unwrap();
        assert_eq!((wide.peb_pointer, narrow.peb_pointer), (0x60, 0x30));
        assert_eq!((wide.self_pointer, narrow.self_pointer), (0x30, 0x18));
        assert_eq!(narrow.pointer_width, 4);
        assert_eq!(
            wide.exception_list, narrow.exception_list,
            "NtTib.ExceptionList is the first field of the TIB at both widths"
        );
    }

    #[test]
    fn there_is_no_teb_layout_for_an_architecture_this_emulator_cannot_execute() {
        let error = teb_link(ProcessArchitecture::Arm64).expect_err("rdex does not emulate ARM64");
        assert!(
            error.to_string().to_lowercase().contains("arm64"),
            "{error}"
        );
    }

    /// The name lookup is what makes a refusal readable, and it has to name the
    /// field a mid-field read lands in rather than only an exact offset.
    #[test]
    fn a_read_inside_a_field_names_that_field_rather_than_the_next_one() {
        let peb = peb(ProcessArchitecture::X64);
        assert_eq!(peb.field_name(0x18), Some("Ldr"));
        assert_eq!(peb.field_name(0x1C), Some("Ldr"));
        assert_eq!(peb.field_name(0x20), Some("ProcessParameters"));
    }

    /// Wave 6 task 7: `PEB.ApiSetMap` is `0x68` on x64 and `0x38` on x86 —
    /// the offset the names table already carried, now read through one
    /// function — and reading it out of a synthetic PEB (which leaves it
    /// zero) is a refusal naming the field, never a map at address zero.
    #[test]
    fn the_api_set_map_pointer_is_read_at_the_offset_each_width_uses() {
        assert_eq!(api_set_map_offset(ProcessArchitecture::X64).unwrap(), 0x68);
        assert_eq!(api_set_map_offset(ProcessArchitecture::X86).unwrap(), 0x38);
        for architecture in [ProcessArchitecture::X64, ProcessArchitecture::X86] {
            let synthetic = peb(architecture);
            let offset = api_set_map_offset(architecture).unwrap();
            assert_eq!(synthetic.field_name(offset), Some("ApiSetMap"));

            let mut memory = mapped(&synthetic);
            let error = api_set_map_pointer(&memory, BASE, architecture)
                .expect_err("a synthetic PEB has no API-set map")
                .to_string();
            assert!(
                error.contains("ApiSetMap") && error.contains("zero"),
                "{error}"
            );

            let pointer: u64 = 0x7FF9_1234_0000;
            let bytes = pointer.to_le_bytes();
            memory
                .write_code(
                    BASE + offset,
                    &bytes[..offsets_for(architecture).unwrap().pointer as usize],
                )
                .unwrap();
            assert_eq!(
                api_set_map_pointer(&memory, BASE, architecture).unwrap(),
                pointer & mask(architecture)
            );
        }
        assert!(api_set_map_offset(ProcessArchitecture::Arm64).is_err());
    }

    fn mask(architecture: ProcessArchitecture) -> u64 {
        match architecture {
            ProcessArchitecture::X86 => 0xFFFF_FFFF,
            _ => u64::MAX,
        }
    }
}
