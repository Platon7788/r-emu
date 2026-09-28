//! A [`ProcessTrait`] whose process is a PE file on disk rather than a dump of
//! one that already ran.
//!
//! [`crate::PeImage`] produces the address space; this produces the *process*:
//! a memory backing an [`Engine`](remu64::Engine) can run against, a module
//! list, and a thread environment block. It is the second implementation of
//! [`ProcessTrait`], and the first one that had to invent anything.
//!
//! # Relocations are applied before the memory is handed out
//!
//! [`PeImage`] relocates into its own image (a [`SparseImage`](crate::pe_image::SparseImage) since task FUZZ-F1), and [`create_memory`] copies
//! that image into a fresh [`OwnedMemory`]. The engine then wraps that in a
//! [`CowMemory`](remu64::memory::CowMemory), so every guest write lands in the
//! overlay and the relocated image is the *base*.
//!
//! That ordering is not an implementation detail, it is the whole reason this
//! type exists rather than "map a PE into the executor's engine after the fact".
//! [`FunctionExecutor::reset_for_reuse`](crate::FunctionExecutor::reset_for_reuse)
//! resets the overlay to the base, so anything written through the engine is
//! gone on the next run. An image relocated *there* would come back
//! unrelocated: every absolute pointer in it pointing at the preferred base,
//! nothing faulting at load, and the wrongness surfacing thousands of
//! instructions later as a jump into whatever now lives at that address. That is
//! the silent-wrong-answer class this project exists to remove, and
//! `rdex/tests/pe_process_test.rs` pins it by running the same function twice
//! across a `reset_for_reuse` and requiring the same answer.
//!
//! The IAT is deliberately on the *other* side of that line — see
//! [`crate::pe_imports`] for why, and why the asymmetry is safe. The `/GS`
//! security cookie is on *this* side of it, for the same reason relocations
//! are: [`PeProcess::security_cookie`] is written into the image buffer at
//! construction, so a guest's `__security_check_cookie` compares against the
//! same canary before and after a reset.
//!
//! # No second `unsafe` block
//!
//! `rdex` is `#![deny(unsafe_code)]` with exactly one `#[allow]`ed block, the
//! mmap keepalive in [`crate::minidump_memory`]. That block exists because a
//! dump's bytes are borrowed from a mapping the loader does not own outright.
//! A PE image's bytes are *ours*: `PeImage` owns its present bytes, `OwnedMemory` owns
//! its regions, and the `Arc<dyn MemoryTrait>` this hands out owns everything it
//! can be asked about. Nothing here needs a lifetime it cannot prove, so nothing
//! here needs an escape hatch.
//!
//! # What is invented, and how a caller finds out
//!
//! A dump records a TEB that a real thread really had. A file records none, so
//! this builds one — and says so through
//! [`ProcessTrait::teb_is_synthetic`], which exists because a doc comment is
//! not a record. Everything invented is listed on
//! [`PeProcess::teb_is_synthetic`] rather than scattered.
//!
//! Page *protections*, by contrast, are not invented: they come from each
//! section's `Characteristics` through the Windows section-to-`PAGE_*` table in
//! [`characteristics_to_permission`](crate::characteristics_to_permission), so
//! [`ProcessTrait::protections_are_synthetic`] stays `false` here. That is a
//! real difference from a dump that lost its memory-info stream, and collapsing
//! the two would tell an analyst their conclusions about page rights are
//! worthless when they are not.
//!
//! # Non-goals, inherited from Stage 5 and restated because they bite here
//!
//! No dependent DLL is loaded, so the module list holds exactly one module: this
//! image. No `DllMain`, no TLS callback and no CRT init runs — the TLS
//! *directory* is parsed and its callbacks exposed
//! ([`PeImage::tls_directory`]), at the image's own width, which is the whole
//! of what that non-goal promised.
//!
//! # Both widths, since production item X6
//!
//! This type used to **refuse** a PE32 image, because everything downstream of
//! it was 64-bit: `Mode64`, the x64 TEB offsets, a trampoline band above 4 GiB.
//! Stages 6.1, 6.2 and 6.3 removed all three — `VMContext` selects the mode and
//! the segment from [`ProcessTrait::get_architecture`],
//! [`AddressSpaceLayout`] carries a 32-bit band whose every byte a 4-byte
//! pointer can name, and [`TebLayout`] carries the 32-bit field offsets — so
//! the refusal became the only thing left, and X6 lifted it. The width reaches
//! this module as a **value** everywhere it matters: the band it maps the TEB
//! and PEB into, the offsets it writes them at, and the number of bytes each
//! store writes. There is no type parameter; the argument for that is on
//! [`PeProcess`] itself.
//!
//! What that does *not* buy is running a 32-bit function, which is Stage
//! 6.5-6.7's ABI work.
//!
//! There **is** a PEB, as of production item **X8**, and there is a precise
//! account of what is in it: [`crate::peb`] models the eight fields the
//! 101-binary sample measured as reached and **refuses** the rest by name, so a
//! guest that reaches `GS:[0x60]` for `ImageBaseAddress`, the process heap or
//! `BeingDebugged` gets the same answer it would get from a dump of the same
//! program, and one that reaches for the loader list gets an error saying
//! `PEB.Ldr` rather than an invented zero. Before X8 this field was null and
//! the same function either faulted or read zeroes depending only on which
//! input format the analyst happened to have — the two formats disagreeing
//! about the same code, which is what the finish-line 2×2 exists to prevent.

use std::path::Path;
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use remu64::Permission;
use remu64::memory::{MemoryTrait, OwnedMemory};

use crate::address_space::AddressSpaceLayout;
use crate::pe_image::{MACHINE_AMD64, MACHINE_I386, PeImage};
use crate::pe_load_config::{
    DEFAULT_SECURITY_COOKIE_32, DEFAULT_SECURITY_COOKIE_64, read_pe_load_config,
};
use crate::peb::{EXCEPTION_CHAIN_END, SyntheticPeb};
use crate::process_trait::{ModuleInfo, ProcessArchitecture, ProcessTrait, VmMemory};
use crate::winapi::TebLayout;

/// Where the synthetic TEB goes unless the caller moves it.
///
/// Chosen to sit in the one gap the emulated environment's own bands leave. In
/// ascending order those are: `VirtualAlloc`'s placement band from
/// [`DEFAULT_VIRTUAL_BASE`](crate::winapi::DEFAULT_VIRTUAL_BASE)
/// (`0x7FF0_0000_0000`) upwards, the process heap at
/// [`DEFAULT_HEAP_BASE`](crate::winapi::DEFAULT_HEAP_BASE)
/// (`0x7FFC_0000_0000`), the API trampolines at
/// [`DEFAULT_TRAMPOLINE_BASE`](crate::winapi::DEFAULT_TRAMPOLINE_BASE)
/// (`0x7FFE_0000_0000`); the executor's stack ended at `0x7FFF_F000_0000`
/// until wave 6 task BAND and now sits below all of them, under
/// `0x7000_0000_0000`. `0x7FFD_0000_0000` is between the heap and the
/// trampolines and is also where a real x64 process keeps its TEBs, so guest
/// code that sanity-checks the value against `lpMaximumApplicationAddress` is
/// satisfied.
pub const DEFAULT_SYNTHETIC_TEB_BASE: u64 = 0x0000_7FFD_0000_0000;

/// How much address space the synthetic TEB owns.
///
/// The highest field this environment writes is the TLS slot array —
/// [`TebLayout::highest_field_end`](crate::winapi::TebLayout::highest_field_end),
/// which for x64 is `0x1480` plus
/// [`TLS_MINIMUM_AVAILABLE`](crate::winapi::TLS_MINIMUM_AVAILABLE) 8-byte slots,
/// ending at `0x1680`; a real x64 TEB is about `0x1838`. Two pages covers both,
/// so a guest reading a TEB field this layer does not model reads a mapped zero
/// rather than faulting at an address that looks like a bug in the emulator.
///
/// The 32-bit band in [`AddressSpaceLayout`] is the same two pages, and the
/// 32-bit TLS array ends far lower (`0xE10` plus 64 *4-byte* slots); the
/// assertion in this module's tests is written over the layout so that it
/// covers both without being told which is which.
pub const SYNTHETIC_TEB_SIZE: u64 = 0x2000;

/// The `ClientId.UniqueProcess` a synthetic TEB reports.
///
/// Invented, and a multiple of four because every Windows process and thread id
/// is — code that sanity-checks one for alignment exists, and there is no reason
/// to fail it. `GetCurrentProcessId` answers with this, and so does a guest that
/// inlines the same TEB read, because both go through the TEB (see
/// [`crate::winapi::environment`]).
pub const DEFAULT_SYNTHETIC_PROCESS_ID: u64 = 0x1000;

/// The `ClientId.UniqueThread` a synthetic TEB reports. Invented, four-aligned,
/// and deliberately not equal to the process id: a process and thread id that
/// happened to match would let a mix-up between the two go unnoticed.
pub const DEFAULT_SYNTHETIC_THREAD_ID: u64 = 0x1004;

/// What a caller of `PeProcess::check_synthetic_bands_clear_the_image` can
/// actually do about a refusal, which is not the same before the process exists
/// as after.
///
/// This type exists because the message used to get that wrong. Every
/// constructor runs the check before it returns, so a band-overlap refusal
/// reaches a caller holding a `Result`, not a `PeProcess` — and the message it
/// held out, "Move it with `PeProcess::with_teb_base`", named a method that
/// consumes a `PeProcess` the caller was never given. An error that instructs
/// the caller to call an unreachable method is worse than one that says
/// nothing, because it costs the reader the time to find out.
#[derive(Clone, Copy)]
enum BandRescue {
    /// The check ran inside a constructor. The placement is still choosable,
    /// but only as an argument to [`PeProcess::from_bytes_at_in_layout`].
    AtConstruction,
    /// The check ran inside a mover, on a process that already exists — so the
    /// mover the caller just called really is the knob to turn, and the
    /// placement it was given is the thing to change.
    AfterConstruction,
}

impl BandRescue {
    /// The sentence appended to a band refusal, naming the route that exists
    /// from where the caller is standing. `mover` is the `PeProcess` method
    /// that moves *this* band, used only in the arm where one can be called.
    fn advice(self, mover: &str) -> String {
        match self {
            Self::AtConstruction => format!(
                "This refusal happens before the constructor returns, so there is no PeProcess to \
                 call PeProcess::{mover} on. Choose the placement at construction instead: \
                 AddressSpaceLayout::with_synthetic_bands_clear_of picks bands clear of this \
                 image, and PeProcess::from_bytes_at_in_layout builds the process in that layout."
            ),
            Self::AfterConstruction => {
                format!("Move it with PeProcess::{mover}, which this process is already past.")
            }
        }
    }
}

/// A PE file, mapped, relocated and given just enough of a process to run a
/// function out of.
///
/// # The X6 genericity decision: `PeProcess` is **not** generic, and the width
/// is a value
///
/// Production plan item **X6** requires this be settled before the type is
/// written rather than after, because "what is the rest of the crate generic
/// over" is cheap now and expensive later. Two candidate answers were already in
/// the tree: `remu64-coverage/src/pe.rs` resolves both optional-header magics
/// into one flat struct with a `bitness` field, and `object` exposes the two
/// widths through the generic `ImageNtHeaders` trait.
///
/// **The answer taken here is the flat one, and the type parameter is refused
/// at three levels for three different reasons.**
///
/// 1. **`ProcessTrait` is `dyn`-safe and used as `&dyn ProcessTrait`.**
///    [`FunctionExecutor`](crate::FunctionExecutor) holds
///    `&'a dyn ProcessTrait` and every consumer downstream of it sees the trait
///    object. A `PeProcess<Nt>` would have its parameter erased at the first
///    coercion, so the parameter could not reach any decision a caller makes —
///    it would exist only to be discarded, while forcing every construction site
///    to name a type it does not otherwise care about.
/// 2. **[`PeImage`] already collapsed the split one layer down.** 5.2 dispatches
///    `load_typed::<Nt>` once, at parse time, and stores flat fields —
///    `machine`, `image_base_field: (offset, width)`, a `Vec<(rva, size)>` of
///    directories. Re-introducing the parameter one layer *up* would mean two
///    representations of the same fact that have to agree, and the failure mode
///    of two facts that must agree is that one day they do not.
/// 3. **A type parameter here would not prevent the bug X6 is actually about.**
///    X6's sharpest bullet is that a binder written for PE32+ writes an 8-byte
///    address into a 4-byte IAT slot and *silently overwrites the next import*,
///    so the guest calls the wrong API with the right arguments. That bug is
///    born at exactly one instruction: the store into the slot. A parameter on
///    `PeProcess` does not reach that store; a **width carried as a value into
///    the store, with a checked narrowing**, does — and it can be tested today,
///    on a machine with no 32-bit support anywhere else in the crate.
///
/// So the genericity lives where it is load-bearing and nowhere else:
/// [`ThunkWidth`](crate::pe_imports::ThunkWidth) in [`crate::pe_imports`],
/// derived from the image's own optional-header magic, dispatching a `match`
/// into `object`'s already-generic thunk reader and sizing the IAT store.
///
/// ## Where each of X6's bullets stands, now that the PE32 refusal is lifted
///
/// | X6 bullet | state |
/// |---|---|
/// | the optional header is a different structure | **done** — `PeImage` reads both magics and stores flat fields, `image_base_field` among them (`+28`/4 bytes at PE32, `+24`/8 at PE32+); `PeProcess` reads those fields and never a header layout |
/// | import tables are 4 bytes wide, ordinal flag is bit 31 | **done, walk and store** — [`ThunkWidth`](crate::pe_imports::ThunkWidth) dispatches `object`'s generic `ImportThunkList::next::<Pe>` *and* sizes the IAT store; `rdex/tests/pe_imports_test.rs` requires the 4-byte answer from a fixture and `rdex/tests/pe_process_host_oracle.rs` cross-checks a real SysWOW64 DLL's slots against the linker's own IAT directory |
/// | every trampoline address must fit in 32 bits | **done** — the *placement* now comes from [`AddressSpaceLayout`] for **this image's** architecture, whose 32-bit trampoline band is `0x7040_0000` with its extent derived from the slot count; the *check* at the store stays, because a loud backstop for an invariant is not redundant with the invariant |
/// | the relocation type is `HIGHLOW`, not `DIR64` | **done by 5.3, confirmed not re-implemented** — `PeImage::relocate` applies both and refuses every other type by name, and `rewrite_mapped_image_base` refuses a PE32 image asked for a base above 4 GiB rather than truncating the field a guest reads to find itself |
/// | `LoadLibraryExW` cannot be the oracle for a 32-bit image | **settled, and split.** `LOAD_LIBRARY_AS_IMAGE_RESOURCE` *does* map a 32-bit SysWOW64 image from this 64-bit process, relocated; `DONT_RESOLVE_DLL_REFERENCES` refuses one with `ERROR_BAD_EXE_FORMAT`. So bytes and relocations are hardware-checked here and **page rights are not**. Both halves are assertions in `rdex/tests/pe_process_host_oracle.rs` |
/// | the TLS directory and load-config are 32-bit structures | **done for both** — [`PeImage::tls_directory`] parses the TLS directory at the image's own width and exposes the callback list without running it, which is what Stage 5's non-goal actually promised; [`read_pe_load_config`](crate::pe_load_config::read_pe_load_config) reads the load config at its own width as far as its own `Size` goes, and this type initialises the `/GS` cookie it names four bytes wide at PE32 and eight at PE32+ — see [`PeProcess::security_cookie`] |
///
/// ## What a 32-bit `PeProcess` still cannot do, and whose it is
///
/// It **loads**. Running a function out of it is Stage 6.5–6.7's — the 32-bit
/// calling convention, the trampoline return path, and the i686 fixture that
/// makes the 32-bit ABI claim as strong as the Win64 one. Nothing in this type
/// pretends otherwise: [`VMContext`](crate::VMContext) already selects
/// `Mode32` and `FS` for an `X86` process, so what is missing is the ABI, not
/// the address space.
pub struct PeProcess {
    image: PeImage,
    name: String,
    path: Option<String>,
    security_cookie: Option<(u64, u64)>,
    teb: u64,
    teb_size: u64,
    peb: SyntheticPeb,
    process_id: u64,
    thread_id: u64,
}

impl PeProcess {
    /// Read the PE at `path` and map it at its preferred base.
    ///
    /// The module name is the file's own name, because that is what
    /// `GetModuleHandleW(L"foo.dll")` will be asked for.
    pub fn open<P: AsRef<Path>>(path: P) -> Result<Self> {
        Self::open_at_inner(path.as_ref(), None)
    }

    /// Read the PE at `path` and map it at `base`, applying base relocations for
    /// the move.
    pub fn open_at<P: AsRef<Path>>(path: P, base: u64) -> Result<Self> {
        Self::open_at_inner(path.as_ref(), Some(base))
    }

    fn open_at_inner(path: &Path, base: Option<u64>) -> Result<Self> {
        let bytes = std::fs::read(path)
            .with_context(|| format!("reading the PE image at {}", path.display()))?;
        let name = path
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_else(|| path.display().to_string());
        let mut process = Self::from_bytes_inner(&name, &bytes, base, None)
            .with_context(|| format!("loading the PE image at {}", path.display()))?;
        process.path = Some(path.display().to_string());
        Ok(process)
    }

    /// Map an image already in memory, under the module name `name`.
    ///
    /// This is the form a fixture uses, and the form a caller that got its bytes
    /// from somewhere other than the filesystem uses. `name` is what the module
    /// list reports and therefore what `GetModuleHandle` matches against.
    pub fn from_bytes(name: &str, file: &[u8]) -> Result<Self> {
        Self::from_bytes_inner(name, file, None, None)
    }

    /// Map an image already in memory at `base`, applying base relocations.
    ///
    /// The synthetic TEB and PEB go where
    /// [`AddressSpaceLayout::for_architecture`] puts them, and an image whose
    /// mapped span covers one of those bands is **refused** here rather than
    /// mapped on top of it. That refusal cannot be taken back afterwards —
    /// there is no process to take it back on — so the refusal names
    /// [`from_bytes_at_in_layout`](Self::from_bytes_at_in_layout), which is
    /// where the placement is choosable.
    pub fn from_bytes_at(name: &str, file: &[u8], base: u64) -> Result<Self> {
        Self::from_bytes_inner(name, file, Some(base), None)
    }

    /// Map an image already in memory at `base`, with the synthetic bands taken
    /// from `layout` rather than from
    /// [`AddressSpaceLayout::for_architecture`].
    ///
    /// **This is the constructor that rescues an image the others refuse.**
    /// Every other constructor runs
    /// [`check_synthetic_bands_clear_the_image`](Self::check_synthetic_bands_clear_the_image)
    /// before it returns, so an image mapped across the layout's synthetic TEB
    /// or PEB never becomes a `PeProcess` at all — and
    /// [`with_teb_base`](Self::with_teb_base), which the refusal used to name,
    /// takes a `PeProcess` by value and so could never be reached from the one
    /// case it was invented for.
    ///
    /// The case is not hypothetical. The WoW64 loader packs the large SysWOW64
    /// DLLs downward from about `0x7040_0000`, and on the host
    /// `rdex/tests/pe_process_host_oracle.rs` measures, nine to eleven of the
    /// 43 modules in `remu64-coverage/samples/deep32.list` are mapped straight
    /// across `0x7020_0000` — *which* of them varying between two runs in one
    /// session. That is why the replacement band is chosen by
    /// [`AddressSpaceLayout::with_synthetic_bands_clear_of`] from the layout and
    /// the image rather than written down anywhere. A caller with its own
    /// opinion can use [`AddressSpaceLayout::with_teb_base`] and
    /// [`AddressSpaceLayout::with_peb_base`] instead.
    ///
    /// What each side checks stays split, because neither side can do the
    /// other's job. `AddressSpaceLayout::validate` has already refused a band
    /// that is unaligned, empty, overlapping another band, past what a guest of
    /// this width can name, or — at 32 bits — at or below the conventional
    /// image base or at or above `SharedUserData`. What a layout cannot know is
    /// where *this* image went, so this constructor still runs the same
    /// image-overlap, band-over-band and ceiling refusals that
    /// [`from_bytes_at`](Self::from_bytes_at) runs.
    ///
    /// `layout` must be for the image's own architecture, and a mismatch is
    /// refused by name. A 32-bit image laid out for an x64 guest would take a
    /// TEB pointer above 4 GiB into the four bytes `FS:[0x18]` has to hold it
    /// in: not a wrong pointer but a truncated one, which is the failure
    /// [`crate::address_space`] exists to make impossible.
    pub fn from_bytes_at_in_layout(
        name: &str,
        file: &[u8],
        base: u64,
        layout: AddressSpaceLayout,
    ) -> Result<Self> {
        Self::from_bytes_inner(name, file, Some(base), Some(layout))
    }

    fn from_bytes_inner(
        name: &str,
        file: &[u8],
        base: Option<u64>,
        layout: Option<AddressSpaceLayout>,
    ) -> Result<Self> {
        let mut image = match base {
            Some(base) => PeImage::load_at(file, base)?,
            None => PeImage::load(file)?,
        };
        let security_cookie = Self::init_security_cookie(&mut image, name)?;

        // Which guest this image is, decided **once**, here, from the image's
        // own `Machine`. Every other statement of it in this file reads this
        // one back through [`PeProcess::get_architecture`].
        //
        // The `other` arm is not reachable through `PeImage`, whose
        // `check_machine` already refuses anything but these two *and* refuses
        // a `Machine` that disagrees with the optional header's width. It is
        // written as a refusal anyway rather than as a `_ => X64` default,
        // because that default is precisely how a third machine would become a
        // 64-bit process that decodes its first instruction into something.
        let architecture = match image.machine() {
            MACHINE_AMD64 => ProcessArchitecture::X64,
            MACHINE_I386 => ProcessArchitecture::X86,
            other => bail!(
                "`{name}` is a machine {other:#06x} image. PeProcess builds a process for \
                 x86-64 ({MACHINE_AMD64:#06x}) and x86 ({MACHINE_I386:#06x}) images, and \
                 defaulting an unknown machine to either one would hand back a process whose \
                 first instruction decodes as something"
            ),
        };

        // The TEB band comes from the layout for the image's own architecture,
        // not from this module's x64 constant. For an x64 image they are the
        // same number — `AddressSpaceLayout` reads `DEFAULT_SYNTHETIC_TEB_BASE`
        // for its x64 band, so this is not a second statement of it — and for a
        // 32-bit image they are not: a hardcoded `0x0000_7FFD_0000_0000` would
        // be a **truncated** pointer in the four bytes `FS:[0x18]` has to hold
        // it in, not a wrong one. Stage 6.2 recorded that the first 32-bit
        // `PeProcess` had to take its TEB from `AddressSpaceLayout::teb()`;
        // this is that.

        // A caller-supplied layout is the whole of production item 79's fix,
        // and the only thing it may not be is a layout for the *other* guest.
        // That mismatch is checked here rather than trusted, because its
        // symptom is a truncated pointer stored quietly rather than a refusal.
        let layout = match layout {
            Some(layout) if layout.architecture() != architecture => bail!(
                "`{name}` is a {}-bit image and the layout handed to \
                 PeProcess::from_bytes_at_in_layout lays out a {}-bit guest. Its synthetic bands \
                 are placed for the wrong width, so this process would store a truncated TEB \
                 pointer rather than a wrong one; build the layout with \
                 AddressSpaceLayout::for_architecture(ProcessArchitecture::{architecture:?})",
                architecture.pointer_width_bits(),
                layout.architecture().pointer_width_bits(),
            ),
            Some(layout) => layout,
            None => AddressSpaceLayout::for_architecture(architecture)?,
        };
        let teb_band = layout.teb();
        // X8's PEB takes its placement from the same layout, for the same
        // reason the TEB does: at 32 bits a band above 4 GiB is not a wrong
        // address but a truncated one, and `FS:[0x30]` has four bytes to hold
        // this pointer in.
        let peb = SyntheticPeb::new(
            architecture,
            layout.peb().base,
            image.base(),
            // The heap band's base *is* the handle `GetProcessHeap` hands back
            // (see `HeapAllocator::handle`), so this points at the
            // environment's one heap rather than inventing a second address
            // for it. If the caller later moves the heap,
            // `install_windows_environment` re-publishes the real handle
            // through `SyntheticPeb::write_process_heap`.
            layout.heap().base,
            image.base() != image.preferred_base(),
        )?;

        let process = PeProcess {
            image,
            name: name.to_string(),
            path: None,
            security_cookie,
            teb: teb_band.base,
            teb_size: teb_band.size,
            peb,
            process_id: DEFAULT_SYNTHETIC_PROCESS_ID,
            thread_id: DEFAULT_SYNTHETIC_THREAD_ID,
        };
        process.check_synthetic_bands_clear_the_image(BandRescue::AtConstruction)?;
        Ok(process)
    }

    /// Initialise the `/GS` security cookie the way ntdll's
    /// `LdrpInitSecurityCookie` does, and say what was written.
    ///
    /// The loader reads `SecurityCookie` out of the load config directory and,
    /// **only if the value there is still the CRT's placeholder**, replaces it
    /// with a fresh one. An image whose cookie is already something else — a
    /// packer that initialised it, a static the build pre-seeded — is left
    /// alone, because a cookie the image already trusts is not the loader's to
    /// change. An image with no load config, one whose structure stops before
    /// `SecurityCookie`, or one that declares a zero VA (`/GS-`) has nothing to
    /// initialise, and this returns `None` for all three without distinguishing
    /// them; [`read_pe_load_config`] does, for a caller that wants to know.
    ///
    /// The width is the image's: four bytes at PE32, eight at PE32+, matching
    /// `__security_cookie`'s own type on each. The placeholder compared against
    /// is the one for that width, so a PE32 image is never mistaken for one
    /// whose cookie has been initialised because its four bytes happen not to
    /// equal the low half of the 64-bit placeholder.
    ///
    /// A `SecurityCookie` VA outside the image is refused: ntdll would write
    /// through it and fault, so the image does not load there either.
    fn init_security_cookie(image: &mut PeImage, name: &str) -> Result<Option<(u64, u64)>> {
        let Some(config) = read_pe_load_config(image)
            .with_context(|| format!("reading `{name}`'s load config directory"))?
        else {
            return Ok(None);
        };
        let Some(va) = config.security_cookie_va.filter(|&va| va != 0) else {
            return Ok(None);
        };
        let width = if image.is_64_bit() { 8 } else { 4 };
        let rva = va.checked_sub(image.base()).ok_or_else(|| {
            anyhow::anyhow!(
                "`{name}`'s load config names a SecurityCookie at VA {va:#x}, below the image's base {:#x}; the Windows loader would write through that address and fault, so it is refused here",
                image.base()
            )
        })?;
        let held = usize::try_from(rva)
            .ok()
            .and_then(|rva| image.image().get(rva..rva.checked_add(width)?))
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "`{name}`'s load config names a SecurityCookie at VA {va:#x} (RVA {rva:#x}), outside its {:#x}-byte image; the Windows loader would write through that address and fault, so it is refused here",
                    image.size_of_image()
                )
            })?;

        let cookie = Self::security_cookie_value(image.base(), image.is_64_bit());
        let (is_placeholder, bytes): (bool, Vec<u8>) = if image.is_64_bit() {
            let held = u64::from_le_bytes(held[..].try_into().expect("eight bytes"));
            (
                held == DEFAULT_SECURITY_COOKIE_64,
                cookie.to_le_bytes().to_vec(),
            )
        } else {
            let held = u32::from_le_bytes(held[..].try_into().expect("four bytes"));
            (
                held == DEFAULT_SECURITY_COOKIE_32,
                (cookie as u32).to_le_bytes().to_vec(),
            )
        };
        if !is_placeholder {
            return Ok(None);
        }
        image
            .write_at_rva(rva, &bytes)
            .with_context(|| format!("initialising `{name}`'s security cookie at {va:#x}"))?;
        Ok(Some((va, cookie)))
    }

    /// The cookie written for an image mapped at `base`, at `is_64_bit`'s width.
    ///
    /// Not random, so a run is reproducible; distinct from the placeholder,
    /// which is what `__security_check_cookie` needs — a function whose
    /// canary is the linker's placeholder is one an attacker can forge the
    /// canary for, and a CRT that finds the placeholder still there at
    /// `__security_init_cookie` time will replace it with something of its
    /// own, which would then differ from what [`PeProcess::security_cookie`]
    /// reported. The low bit is forced on: both placeholders have it clear, so
    /// the result can never equal either for any base, and it can never be
    /// zero, which the CRT also treats as uninitialised.
    ///
    /// Folding in `base >> 12` (the page number of the base) means two mappings
    /// of the same image at different bases carry different cookies, as they
    /// would under the real loader, without any of the randomness that would
    /// make a trace differ between two runs of the same input.
    fn security_cookie_value(base: u64, is_64_bit: bool) -> u64 {
        if is_64_bit {
            (DEFAULT_SECURITY_COOKIE_64 ^ (base >> 12)) | 1
        } else {
            u64::from((DEFAULT_SECURITY_COOKIE_32 ^ (base >> 12) as u32) | 1)
        }
    }

    /// What was done about the `/GS` security cookie: `Some((va, value))` when
    /// the load config named a cookie holding the CRT's placeholder and this
    /// process replaced it with `value` at `va`; `None` when there was nothing
    /// to do — no load config, no `SecurityCookie` field, a zero VA, or a
    /// cookie that was already something other than the placeholder and was
    /// left as found.
    ///
    /// The value is deterministic — `placeholder ^ (base >> 12) | 1` at the
    /// image's own width — rather than random as ntdll's is, so a run is
    /// reproducible; it is distinct from the placeholder for every base, which
    /// is what `__security_check_cookie` needs. A PE32 image's value is its
    /// four bytes zero-extended.
    pub fn security_cookie(&self) -> Option<(u64, u64)> {
        self.security_cookie
    }

    /// Put the synthetic TEB somewhere other than
    /// [`AddressSpaceLayout::teb`]'s band for this image's architecture — which
    /// is [`DEFAULT_SYNTHETIC_TEB_BASE`] for an x64 image and `0x7020_0000` for
    /// a 32-bit one.
    ///
    /// **This is not the escape hatch for an image that covers the default
    /// band**, and used to be described as though it were. It takes a
    /// `PeProcess`, and a `PeProcess` whose image covers a synthetic band does
    /// not exist: every constructor refuses one before returning. That case is
    /// [`from_bytes_at_in_layout`](Self::from_bytes_at_in_layout)'s.
    ///
    /// What this is for is a caller that wants the TEB somewhere specific for a
    /// reason of its own — reproducing a run, or making room for something the
    /// layout does not model — on a process that already loaded. `base` must be
    /// page-aligned, because
    /// [`MemoryTrait::map`] *asserts* alignment rather than returning an error,
    /// and an unaligned value would abort the process inside `create_memory`
    /// instead of being reported here.
    pub fn with_teb_base(mut self, base: u64) -> Result<Self> {
        if !base.is_multiple_of(remu64::DEFAULT_PAGE_SIZE) {
            bail!(
                "the synthetic TEB base {base:#x} is not page-aligned ({:#x}); MemoryTrait::map \
                 asserts alignment rather than reporting it, so this is refused here instead of \
                 aborting the process later",
                remu64::DEFAULT_PAGE_SIZE
            );
        }
        self.teb = base;
        self.check_synthetic_bands_clear_the_image(BandRescue::AfterConstruction)?;
        Ok(self)
    }

    /// Put the synthetic PEB somewhere other than the layout's own band, on a
    /// process that already loaded.
    ///
    /// The same knob [`with_teb_base`](Self::with_teb_base) is, with the same
    /// alignment refusal and the same limit: an image that *covers* the band
    /// never reaches here, because the constructor refused it first.
    pub fn with_peb_base(mut self, base: u64) -> Result<Self> {
        self.peb = SyntheticPeb::new(
            self.get_architecture(),
            base,
            self.base(),
            self.peb.process_heap(),
            self.image.base() != self.image.preferred_base(),
        )?;
        self.check_synthetic_bands_clear_the_image(BandRescue::AfterConstruction)?;
        Ok(self)
    }

    /// The PEB this process invented, and the account of what is in it.
    pub fn peb(&self) -> &SyntheticPeb {
        &self.peb
    }

    /// The mapped, relocated image.
    pub fn image(&self) -> &PeImage {
        &self.image
    }

    /// The base the image was mapped at.
    pub fn base(&self) -> u64 {
        self.image.base()
    }

    /// The image's entry point as an absolute address, or `None` for an image
    /// that declares none. Nothing runs it — Stage 5's non-goals — so this is
    /// for a caller that wants to run it deliberately.
    pub fn entry_point(&self) -> Option<u64> {
        self.image.entry_point()
    }

    /// The name this image is known by in the module list.
    pub fn module_name(&self) -> &str {
        &self.name
    }

    /// Where the synthetic TEB was placed.
    pub fn teb(&self) -> u64 {
        self.teb
    }

    /// The shape of that TEB, for **this image's** architecture.
    ///
    /// Taken from [`AddressSpaceLayout`], which is also where the band it sits
    /// in comes from, so the address and the field offsets can only ever
    /// describe the same guest. See [`build_memory`](Self::build_memory).
    pub fn teb_layout(&self) -> TebLayout {
        AddressSpaceLayout::for_architecture(self.get_architecture())
            .expect("PeProcess refuses any image whose architecture rdex cannot lay out")
            .teb_fields()
    }

    /// **Always `true`.** This TEB was built by
    /// [`create_memory`](ProcessTrait::create_memory), not captured from a
    /// thread that existed, and a caller must not read a conclusion out of it
    /// that it would read out of a dump's.
    ///
    /// What is real in it: `ClientId.UniqueProcess` and `ClientId.UniqueThread`
    /// are the invented ids this process reports consistently through both the
    /// `GetCurrentThreadId` shim and a guest's own inlined `gs:[0x48]`, so the
    /// two agree; `NtTib.Self` points at the TEB. Everything the emulated
    /// environment writes later — `LastErrorValue`, the TLS slots — is real in
    /// the sense that this run put it there.
    ///
    /// `ProcessEnvironmentBlock` points at a PEB this layer built (production
    /// item **X8**). It is synthetic in exactly the sense this whole method is:
    /// [`crate::peb`] models eight fields and states a reason for each, and
    /// reading any other one **fails the run naming the field** rather than
    /// answering with an invented zero. `NtTib.ExceptionList` holds the SEH
    /// chain terminator at 32 bits and the zero Windows leaves at 64.
    ///
    /// What is **not** there, and reads back as zero:
    ///
    /// - `NtTib.StackBase` and `NtTib.StackLimit`. The stack is mapped by
    ///   [`FunctionExecutor`](crate::FunctionExecutor), which is a layer this
    ///   type does not know about, so filling these would mean guessing an
    ///   extent. Code that bounds-checks a pointer against them — a stack probe,
    ///   an `alloca` guard — sees `0..0`.
    /// - `ThreadLocalStoragePointer`, and everything the PE's own TLS directory
    ///   would populate. Stage 5 does not run TLS callbacks or allocate a TLS
    ///   block.
    pub fn teb_is_synthetic(&self) -> bool {
        true
    }

    /// The `(start, end)` spans this process really owns: the whole image, and
    /// the synthetic TEB.
    ///
    /// The image span is reported **whole**, including the gaps between
    /// sections that [`PeImage::map_into`] deliberately leaves unmapped. That is
    /// the point of reporting it. Those gaps are address space the image
    /// declares and no section claims, and `pe_image` leaves them unmapped so a
    /// guest that touches one faults naming the address — a finding. The
    /// zero-page filler's whole job is to answer such faults with an invented
    /// page, so if this span stopped at each section boundary the filler would
    /// quietly erase exactly the finding the loader arranged to produce.
    pub fn captured_ranges(&self) -> Vec<(u64, u64)> {
        vec![
            (self.base(), self.base() + self.image.size_of_image()),
            (self.teb, self.teb + self.teb_size),
            (self.peb.base(), self.peb.end()),
        ]
    }

    /// Refuse a TEB or PEB placement that lands inside the image, or on the
    /// other one.
    ///
    /// `OwnedMemory::map` would refuse the overlap on its own, but from inside
    /// `create_memory`, whose error says only that two ranges collide. Checked
    /// here, the message can say which two — and, through `rescue`, what the
    /// caller can actually do about it from where it is standing.
    fn check_synthetic_bands_clear_the_image(&self, rescue: BandRescue) -> Result<()> {
        let image_end = self.base() + self.image.size_of_image();
        for (what, base, end, mover) in [
            ("TEB", self.teb, self.teb + self.teb_size, "with_teb_base"),
            ("PEB", self.peb.base(), self.peb.end(), "with_peb_base"),
        ] {
            if base < image_end && self.base() < end {
                bail!(
                    "the synthetic {what} at {base:#x}..{end:#x} overlaps `{}`, which is mapped \
                     at {:#x}..{image_end:#x}. {}",
                    self.name,
                    self.base(),
                    rescue.advice(mover),
                );
            }
            // **The truncation check, at the point the address is chosen.** The
            // layout's own bands already satisfy this by construction — that is
            // what `AddressSpaceLayout::validate` is for — but `with_teb_base`
            // and `with_peb_base` take an address from a caller, and a 32-bit
            // guest handed a band above 4 GiB does not get a wrong pointer, it
            // gets a truncated one. `write_pointer` refuses the store as a
            // backstop; refusing here says which knob to turn instead of
            // failing inside `create_memory`.
            let ceiling = self.get_architecture().max_user_address();
            if end - 1 > ceiling {
                bail!(
                    "the synthetic {what} at {base:#x}..{end:#x} reaches past the highest address \
                     a {}-bit guest can name ({ceiling:#x}), so this process could only store \
                     that placement truncated. {}",
                    self.get_architecture().pointer_width_bits(),
                    rescue.advice(mover),
                );
            }
        }
        // Two invented structures that overlapped each other would be a PEB
        // whose first bytes are the tail of a TEB. Every field would still read
        // plausibly, which is the only reason it is worth checking.
        if self.peb.base() < self.teb + self.teb_size && self.teb < self.peb.end() {
            bail!(
                "the synthetic PEB at {:#x}..{:#x} overlaps the synthetic TEB at {:#x}..{:#x}",
                self.peb.base(),
                self.peb.end(),
                self.teb,
                self.teb + self.teb_size
            );
        }
        Ok(())
    }

    /// Build the process's address space: the relocated image, then the TEB.
    fn build_memory(&self) -> Result<OwnedMemory> {
        let mut memory = OwnedMemory::new();
        self.image
            .map_into(&mut memory)
            .with_context(|| format!("mapping `{}` at {:#x}", self.name, self.base()))?;

        memory
            .map(
                self.teb,
                self.teb_size as usize,
                Permission::READ | Permission::WRITE,
            )
            .with_context(|| {
                format!(
                    "mapping the synthetic TEB at {:#x} for {:#x} bytes",
                    self.teb, self.teb_size
                )
            })?;

        memory
            .map(
                self.peb.base(),
                self.peb.size() as usize,
                Permission::READ | Permission::WRITE,
            )
            .with_context(|| {
                format!(
                    "mapping the synthetic PEB at {:#x} for {:#x} bytes",
                    self.peb.base(),
                    self.peb.size()
                )
            })?;

        // A freshly mapped region is zeroed, so only the non-zero fields are
        // written — and for the PEB, only the modelled ones. Every other byte
        // stays zero on purpose: that is what `SyntheticPeb::refuse_read` keys
        // off to tell "a field this layer answers" from "a zero it made up".
        //
        // `ProcessEnvironmentBlock` used to be left zero here, and the comment
        // that said so called zero "the honest encoding of *there is no PEB*".
        // It was, until X8 built one. Leaving it zero now would be the two
        // input formats disagreeing about the same code: the dump path points
        // this field at the process's real PEB, so a function reaching it would
        // work from a dump and read invented zeroes from a PE.
        //
        // Every offset comes from the [`TebLayout`] for **this image's**
        // architecture, not from a constant, and since X6 lifted the PE32
        // refusal both arms are reached. A hardcoded x64 offset here would be a
        // second statement of the image's architecture, free to disagree with
        // the first — and the disagreement would be silent, because `+0x30` and
        // `+0x40` name live fields in a 32-bit TEB too.
        let teb_layout = self.teb_layout();
        for (address, value) in [
            (teb_layout.self_pointer(self.teb), self.teb),
            (teb_layout.client_id_process(self.teb), self.process_id),
            (teb_layout.client_id_thread(self.teb), self.thread_id),
        ] {
            match teb_layout.pointer_bytes() {
                4 => memory.write_u32(address, value as u32)?,
                _ => memory.write_u64(address, value)?,
            }
        }

        // `TEB.ProcessEnvironmentBlock`, at the offset *this guest's*
        // architecture reads it from. This is the field X8 is about.
        Self::write_pointer(
            &mut memory,
            teb_layout.peb(self.teb),
            self.peb.base(),
            teb_layout.pointer_bytes(),
        )?;

        // `NtTib.ExceptionList`, at offset 0 in both architectures -- which
        // is why it is stated here rather than chosen by `TebLayout`. A
        // 32-bit `__try` prologue writes this and its epilogue restores it
        // with **no exception involved**, so it needs a plausible terminator
        // before the prologue ever reads it; `--peb` measured it touched at
        // 51,514 sites in 42 of 43 32-bit binaries, more than every PEB field
        // combined. At 64 bits Windows leaves it zero, because x64 SEH is
        // table-driven and nothing chains through the TIB, so the honest
        // value there is the zero the mapping already holds.
        if self.get_architecture() == ProcessArchitecture::X86 {
            Self::write_pointer(
                &mut memory,
                self.teb,
                EXCEPTION_CHAIN_END,
                teb_layout.pointer_bytes(),
            )?;
        }

        self.peb.write_into(&mut memory)?;

        Ok(memory)
    }

    /// Store a guest pointer at the guest's own width.
    ///
    /// The width is a value rather than a type parameter for exactly the reason
    /// [`crate::pe_imports::ThunkWidth`] is: an 8-byte store into a 4-byte
    /// field does not fail, it writes into the next field. In a 32-bit TEB the
    /// field after `ProcessEnvironmentBlock` is `LastErrorValue`.
    ///
    /// **What actually defends against that, measured rather than assumed.**
    /// X6's mutation run injected exactly this — the 4-byte arm below replaced
    /// by `write_u64` — and **every test stayed green**. It has to: this runs
    /// over a freshly mapped, zeroed region, every value it stores fits in four
    /// bytes because the layout guarantees it, and so the extra four bytes are
    /// zeroes written over zeroes. The store width alone is *unobservable* once
    /// the value fits.
    ///
    /// So the defence is not the width, it is the **narrowing refusal below**,
    /// and the invariant it backs up: `AddressSpaceLayout` places both bands
    /// under the guest's ceiling, `check_synthetic_bands_clear_the_image`
    /// refuses a caller-supplied band that is not, and this refuses the store.
    /// Injecting a placement from the x64 layout into a 32-bit process turns
    /// five tests red *here*, at this `try_from`. That is the chain X6's bullet
    /// is really about; the width is what makes the refusal possible, not what
    /// performs it.
    fn write_pointer(
        memory: &mut OwnedMemory,
        at: u64,
        value: u64,
        width: u64,
    ) -> anyhow::Result<()> {
        match width {
            4 => {
                let narrow = u32::try_from(value).map_err(|_| {
                    anyhow::anyhow!(
                        "{value:#x} does not fit the 4-byte pointer field at {at:#x}; storing it \
                         would truncate rather than fail"
                    )
                })?;
                memory.write_u32(at, narrow)?;
            }
            8 => memory.write_u64(at, value)?,
            other => bail!("no {other}-byte pointer store exists"),
        }
        Ok(())
    }

    fn module_info(&self) -> ModuleInfo {
        ModuleInfo {
            name: self.name.clone(),
            base_address: self.base(),
            size: self.image.size_of_image(),
            path: self.path.clone(),
        }
    }
}

impl ProcessTrait for PeProcess {
    fn get_module_by_name(&self, name: &str) -> Option<ModuleInfo> {
        crate::winapi::module_name_matches(name, &self.name).then(|| self.module_info())
    }

    fn get_module_base_address(&self, name: &str) -> Option<u64> {
        self.get_module_by_name(name)
            .map(|module| module.base_address)
    }

    /// Exactly one module: this image.
    ///
    /// Stage 5 loads no dependent DLLs, so there is no `kernel32` in here to
    /// find. That is the reason import binding gives *every* import a
    /// trampoline rather than resolving any of them against a module list —
    /// there is no module list to resolve against, and inventing one would be
    /// worse than the trampoline, which at least fails at the call site naming
    /// the API.
    fn list_modules(&self) -> Vec<ModuleInfo> {
        vec![self.module_info()]
    }

    fn find_module_for_address(&self, address: u64) -> Option<crate::process_trait::ModuleHit> {
        let base = self.base();
        (address >= base && address < base + self.image.size_of_image()).then(|| {
            crate::process_trait::ModuleHit {
                name: self.name.clone(),
                base,
                offset: address - base,
            }
        })
    }

    fn create_memory(&self) -> Result<VmMemory> {
        Ok(Arc::new(self.build_memory()?))
    }

    fn get_teb_address(&self) -> Result<u64> {
        Ok(self.teb)
    }

    /// See [`PeProcess::captured_ranges`] — overridden because the empty
    /// default means "nothing is protected" to the zero-page filler.
    fn captured_ranges(&self) -> Vec<(u64, u64)> {
        PeProcess::captured_ranges(self)
    }

    /// **`false`**, and that is a real answer rather than an unexamined
    /// default. Every page's rights come from its section's `Characteristics`
    /// through the same `PAGE_*` table the Windows loader uses; nothing here is
    /// a guess, so a conclusion drawn about what a page was allowed to do is
    /// worth something.
    fn protections_are_synthetic(&self) -> bool {
        false
    }

    fn teb_is_synthetic(&self) -> bool {
        PeProcess::teb_is_synthetic(self)
    }

    /// The PEB this process invented, so a run can refuse a read of a field it
    /// does not model instead of answering with a zero.
    fn synthetic_peb(&self) -> Option<SyntheticPeb> {
        Some(self.peb.clone())
    }

    /// Read off the image's own `Machine`, which is what production item 6.1
    /// asks `get_architecture` to become — and, since X6, both arms are
    /// reached. This is the value [`VMContext`](crate::VMContext) turns into
    /// `Mode32`/`Mode64` and `FS`/`GS`, and the value
    /// [`WindowsEnvironment::from_process`](crate::winapi::WindowsEnvironment)
    /// turns into an [`AddressSpaceLayout`], so a `PeProcess` that lied here
    /// would place a 32-bit guest's trampolines above 4 GiB.
    ///
    /// The `_` arm cannot fire: [`PeProcess::from_bytes`] refuses any machine
    /// but these two by number, so this is a total match written as a partial
    /// one, not a default.
    fn get_architecture(&self) -> ProcessArchitecture {
        match self.image.machine() {
            MACHINE_I386 => ProcessArchitecture::X86,
            _ => ProcessArchitecture::X64,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The bands the emulated environment places things in, and the TEB's gap
    /// between them. A future move of any band has to move the TEB too, and
    /// this is what says so.
    #[test]
    fn the_synthetic_teb_sits_in_the_gap_between_the_heap_and_the_trampolines() {
        use crate::winapi::{DEFAULT_HEAP_BASE, DEFAULT_HEAP_SIZE, DEFAULT_TRAMPOLINE_BASE};

        // `const` blocks, so a band that moves is a *compile* error rather than
        // a test failure: whoever moves the heap or the trampolines finds out
        // while they are still editing.
        const {
            assert!(
                DEFAULT_SYNTHETIC_TEB_BASE >= DEFAULT_HEAP_BASE + DEFAULT_HEAP_SIZE,
                "the synthetic TEB must start above the process heap"
            );
        }
        const {
            assert!(
                DEFAULT_SYNTHETIC_TEB_BASE + SYNTHETIC_TEB_SIZE <= DEFAULT_TRAMPOLINE_BASE,
                "the synthetic TEB must end below the API trampoline region"
            );
        }
        assert!(
            DEFAULT_SYNTHETIC_TEB_BASE.is_multiple_of(remu64::DEFAULT_PAGE_SIZE),
            "MemoryTrait::map asserts page alignment"
        );
    }

    /// The TEB has to be big enough for the highest field this environment
    /// writes, which is the last TLS slot.
    #[test]
    fn the_synthetic_teb_covers_the_tls_slot_array() {
        // Asked of the layout rather than recomputed from a base and a stride,
        // so the check covers the 32-bit shape too the moment X6 lets a PE32
        // image through: `highest_field_end` scales by *that* architecture's
        // pointer width.
        for architecture in [ProcessArchitecture::X64, ProcessArchitecture::X86] {
            let layout = AddressSpaceLayout::for_architecture(architecture).unwrap();
            let last_slot_end = layout.teb_fields().highest_field_end(layout.teb().base);
            assert!(
                layout.teb().end() >= last_slot_end,
                "the {architecture:?} TEB band is {:#x}..{:#x} but TlsSetValue writes up to \
                 {last_slot_end:#x}",
                layout.teb().base,
                layout.teb().end()
            );
        }
    }

    /// A process and thread id that were equal would let a mix-up between the
    /// two read as correct.
    #[test]
    fn the_invented_client_id_halves_differ_and_are_four_aligned() {
        assert_ne!(DEFAULT_SYNTHETIC_PROCESS_ID, DEFAULT_SYNTHETIC_THREAD_ID);
        assert_eq!(DEFAULT_SYNTHETIC_PROCESS_ID % 4, 0);
        assert_eq!(DEFAULT_SYNTHETIC_THREAD_ID % 4, 0);
    }
}
