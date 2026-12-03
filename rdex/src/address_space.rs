//! Where rdex puts the things it invents, chosen by the guest's architecture.
//!
//! # Why this exists
//!
//! Every address rdex synthesises — the stack it maps for a call, the heap
//! `RtlAllocateHeap` hands out of, the page of `INT3` an emulated import lives
//! on, the band `VirtualAlloc(NULL, …)` searches — used to be a `const` in
//! whichever module needed it. Each one was chosen to be clear of the others by
//! reading the others' doc comments, and every one of them was **above 4 GiB**:
//! `0x0000_7FFF_F000_0000`, `0x0000_7FFC_0000_0000`, `0x0000_7FFE_0000_0000`.
//!
//! For a 64-bit guest that is fine. For a 32-bit guest it is not a wrong answer
//! but a **truncated pointer**: the guest stores a trampoline address in a
//! 4-byte import thunk, the top half falls off, and the call goes somewhere
//! else entirely. That failure surfaces thousands of instructions from its
//! cause, which is the shape of bug this crate keeps removing.
//!
//! So the bands become a *layout*, and the layout is chosen by
//! [`ProcessArchitecture`]. The whole-layout invariants below are then checked
//! once, over [`AddressSpaceLayout::bands`], rather than band by band — a band
//! added later is covered by construction rather than by whoever adds it
//! remembering to extend a test.
//!
//! # The 32-bit band, and why it is where it is
//!
//! A 32-bit Windows process owns `0x0001_0000 … 0x7FFE_0000`; the last page is
//! `SharedUserData`, which is mapped by the kernel and is not ours. An `.exe`
//! is conventionally based at [`TYPICAL_IMAGE_BASE_32`] and a DLL at
//! `0x1000_0000`, and images stretch upward from there. So the synthetic bands
//! sit **high**: above anything an image is likely to occupy and below
//! [`SHARED_USER_DATA_32`], packed into the region from `0x7000_0000` up.
//!
//! # The trampoline region is sized and placed as one decision
//!
//! [`DEFAULT_TRAMPOLINE_SLOTS`] is 4096, grown from 256 after 62 of 101 sample
//! binaries were measured to exceed the old size. The band's *size* is
//! therefore derived from the slot count rather than written down separately,
//! and the "nothing above 4 GiB" invariant is asserted over the band's **end**.
//! Growing the slot count again cannot silently push the last trampoline over
//! `0xFFFF_FFFF`, because the same assertion covers it.
//!
//! [`ThunkWidth::encode`](crate::pe_imports) already refuses an address that
//! does not fit in the thunk it is writing, so that failure is loud today. This
//! layout is built so it cannot arise; the refusal stays, because a loud
//! backstop for an invariant is not redundant with the invariant.

use crate::thread_context::ProcessArchitecture;
use anyhow::{Context, Result, bail};

// The bands' default bases and sizes, defined here below the modules that
// use them and re-exported at their old paths (task ARCH-AUDIT-1).

/// Where a `VirtualAlloc(NULL, …)` starts looking for room.
///
/// Below the default heap (`0x7FFC_0000_0000`) and the trampoline page
/// (`0x7FFE_0000_0000`) — and above the executor's stack, which has sat under
/// `0x7000_0000_0000` since wave 6 task BAND — with 48
/// GiB of room in front of the first of them.
pub const DEFAULT_VIRTUAL_BASE: u64 = 0x0000_7FF0_0000_0000;

/// Where the heap region goes if the caller does not choose. Clear of the
/// trampoline page and of the stack [`FunctionExecutor`](crate::FunctionExecutor)
/// maps for itself.
pub const DEFAULT_HEAP_BASE: u64 = 0x0000_7FFC_0000_0000;

/// How much address space the heap gets by default: 1 MiB, which is far more
/// than a single dumped function realistically asks for and small enough that
/// mapping it costs nothing.
pub const DEFAULT_HEAP_SIZE: u64 = 0x0010_0000;

/// Bytes of address space each emulated import owns.
///
/// Only the first byte is ever executed. The slot is padded out to 16 so that a
/// trampoline address is recognisably aligned and a stray jump into the middle
/// of the page can be rejected rather than silently mapped to the wrong API.
pub const TRAMPOLINE_STRIDE: u64 = 16;

/// How many emulated imports a table holds unless the caller says otherwise.
///
/// **This was 256** — one page at [`TRAMPOLINE_STRIDE`] bytes a slot — and 256
/// is not enough for a real program. Measured over the 101 shipped binaries in
/// `remu64-coverage/samples/` (`cargo run --release -p remu64-coverage --
/// --imports`, which reports each binary's distinct imported functions):
///
/// | distinct imports | binaries |
/// |---|---|
/// | > 256 | **62 of 101** |
/// | > 512 | 28 |
/// | > 1024 | 10 |
/// | > 2048 | 2 |
/// | > 4096 | **0** |
///
/// The median binary imports 331 functions and the largest, `shell32.dll`,
/// imports 2916 — 11.4× the old capacity. Nothing in the sample exceeds 4096,
/// so this default covers every one of them with room left for the emulated
/// APIs the environment registers on its own behalf, and the failure it
/// replaces was not subtle: [`Trampolines::reserve`](crate::winapi::Trampolines::reserve) refuses, so *loading* a
/// program with 300 imports failed outright.
///
/// 4096 slots is 64 KiB of guest address space — sixteen pages of `INT3`,
/// which costs nothing next to the images being emulated.
pub const DEFAULT_TRAMPOLINE_SLOTS: usize = 4096;

/// Where the trampoline page goes if the caller does not choose.
///
/// It sits above the heap region and looks like a user-mode address, so guest
/// code that sanity-checks a function pointer is satisfied. It is inside the
/// range Windows loads 64-bit DLLs into, and a real dump may already own it,
/// which is why `VMContext::new` and `WindowsEnvironment::from_process` place
/// the region against the process's memory
/// ([`AddressSpaceLayout::with_trampolines_placed`](crate::AddressSpaceLayout::with_trampolines_placed),
/// H10) before anything installs it. [`Trampolines::install`](crate::winapi::Trampolines::install) still probes
/// upwards, as a net under that placement.
pub const DEFAULT_TRAMPOLINE_BASE: u64 = 0x0000_7FFE_0000_0000;

/// Where the synthetic TEB goes unless the caller moves it.
///
/// Chosen to sit in the one gap the emulated environment's own bands leave. In
/// ascending order those are: `VirtualAlloc`'s placement band from
/// [`DEFAULT_VIRTUAL_BASE`]
/// (`0x7FF0_0000_0000`) upwards, the process heap at
/// [`DEFAULT_HEAP_BASE`]
/// (`0x7FFC_0000_0000`), the API trampolines at
/// [`DEFAULT_TRAMPOLINE_BASE`]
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
/// assertion in `pe_process`'s tests is written over the layout so that it
/// covers both without being told which is which.
pub const SYNTHETIC_TEB_SIZE: u64 = 0x2000;

/// `SharedUserData` on 32-bit Windows: kernel-mapped, and the ceiling of a
/// 32-bit user address space. Nothing this crate synthesises may reach it.
pub const SHARED_USER_DATA_32: u64 = 0x7FFE_0000;

/// The conventional `.exe` image base on 32-bit Windows. Nothing this crate
/// synthesises may sit at or below it, because that is where the image under
/// analysis goes.
pub const TYPICAL_IMAGE_BASE_32: u64 = 0x0040_0000;

/// Top of the low canonical half on x86-64 — the highest address a user-mode
/// pointer can hold on the hardware this emulator models. Lives in the
/// ceilings registry since wave 6 (D7); re-exported here because this is the
/// path callers found it at.
pub use crate::limits::MAX_USER_ADDRESS_64;

/// Where a call made by this crate returns to in a 64-bit guest: the
/// non-canonical address `FunctionExecutor` has used since before this layout
/// existed. See [`AddressSpaceLayout::return_sentinel`].
pub const RETURN_SENTINEL_64: u64 = 0xFFFF_8000_0000_0000;

/// The same sentinel for a 32-bit guest: the last page a 32-bit pointer can
/// name, well above [`SHARED_USER_DATA_32`] and so above every band.
pub const RETURN_SENTINEL_32: u64 = 0xFFFF_F000;

/// Highest address a 32-bit pointer can hold at all. The 32-bit layout is held
/// to [`SHARED_USER_DATA_32`], which is far stricter; this is the constant the
/// *truncation* argument is actually about, and both are asserted. Lives in
/// the ceilings registry since wave 6 (D7); re-exported here.
pub use crate::limits::MAX_USER_ADDRESS_32;

// ---------------------------------------------------------------------------
// The 32-bit band.
//
// Ordered ascending, with a gap between each pair. Since H10 the heap and the
// trampolines are *placed* (`with_heap_placed`, `with_trampolines_placed`) by
// the stack's search: when the process holds memory at their preferred base
// they move down under it, stepping over every other band, so neither lands
// in the TEB, PEB or trampoline band. `HeapAllocator::install` (one heap size,
// 1 MiB, further up, 64 times) and `Trampolines::install` (one region, 64 KiB,
// further up, 256 times) still retry, but only as a net for memory mapped
// after the layout was placed; that retry does not ask the layout, and before
// H10 it walked a 32-bit heap whose base was covered for 2 MiB into the TEB's
// band at `0x7020_0000`.
// ---------------------------------------------------------------------------

/// 32-bit heap band: 1 MiB at `0x7000_0000`, the same size the 64-bit heap gets.
const HEAP_BASE_32: u64 = 0x7000_0000;
/// 32-bit synthetic-TEB band, 1 MiB above the heap's end.
const TEB_BASE_32: u64 = 0x7020_0000;
/// 32-bit synthetic-PEB band, 1 MiB above the TEB's end. A band of its own
/// rather than a tail of the TEB's, because the two are separate structures a
/// guest reaches by separate routes: `FS:[0x30]` names this one, and a
/// refusal that says "the PEB" has to be able to tell them apart by address.
const PEB_BASE_32: u64 = 0x7030_0000;
/// 32-bit trampoline band, 1 MiB above the PEB's end.
const TRAMPOLINE_BASE_32: u64 = 0x7040_0000;
/// Where `VirtualAlloc(NULL, …)` starts looking in a 32-bit guest, ~12 MiB
/// above the trampolines' end.
const VIRTUAL_BASE_32: u64 = 0x7100_0000;
/// Lowest address of the 32-bit call stack. It runs up to `0x7FF0_0000`, one
/// megabyte short of [`SHARED_USER_DATA_32`].
const STACK_BASE_32: u64 = 0x7FE0_0000;
/// 1 MiB — what `CreateThread` reserves for a 32-bit thread by default, so a
/// guest that overflows this stack would have overflowed on Windows too.
const STACK_SIZE_32: u64 = 0x0010_0000;
/// Everything from [`VIRTUAL_BASE_32`] up to the stack is the `VirtualAlloc`
/// band: 238 MiB.
const VIRTUAL_SIZE_32: u64 = STACK_BASE_32 - VIRTUAL_BASE_32;

// ---------------------------------------------------------------------------
// The 64-bit band — the addresses rdex has always used (the stack moved in wave
// 6 task BAND), restated here as one layout instead of five constants in five
// modules. The values other than the stack's are *read from*
// those constants rather than copied, so this is not a second statement of any
// of them.
// ---------------------------------------------------------------------------

/// The **top** of the 64-bit call stack, which is what `FunctionExecutor`
/// reports as its `stack_base`; the band is this minus [`STACK_SIZE_64`].
///
/// It was `0x0000_7FFF_F000_0000` until wave 6 task BAND, and that was inside
/// the range Windows loads images into (`WINDOWS_IMAGE_RANGE_64`). On the
/// boot of 2026-09-23 the host put `ntdll`, `kernel32`, `KernelBase` and
/// `wintrust` inside `0x7FFF_E000_0000..0x7FFF_F000_0000`, and every executor
/// built over a process holding one of them was refused with "Memory overlap
/// with base".
///
/// `0x7000_0000_0000` is almost 16 TiB below that range. Measured the same day over
/// all 255 processes on the host whose address space could be read
/// (`VirtualQueryEx`, every region that was not free): no region of any kind —
/// image, mapped or private, committed or only reserved — touched the 256 MiB
/// below it, while the old band was covered by committed memory in 253 of
/// them. That is a measurement and not a rule: a JIT reserves where it likes,
/// and a dump can hold anything. So this is only the *preferred* place, and
/// [`AddressSpaceLayout::with_stack_placed`] moves the band down past
/// whatever the process really has mapped there.
const STACK_TOP_64: u64 = 0x0000_7000_0000_0000;
/// 256 MiB, unchanged from the value `FunctionExecutor::setup_stack` has always
/// passed.
const STACK_SIZE_64: u64 = 0x1000_0000;
/// The lowest a 64-bit stack is moved to when its preferred band is taken:
/// 4 GiB, so no stack address survives truncation to 32 bits. A guest that
/// drops the top half of a stack pointer then faults on it rather than
/// reading some other stack slot.
const STACK_FLOOR_64: u64 = 0x0000_0001_0000_0000;

/// Where 64-bit Windows puts relocated images: EXEs from `0x7FF6_0000_0000`,
/// DLLs from `0x7FF8_0000_0000` up to the top of the user address space.
///
/// The rule relied on is the entropy high-entropy ASLR (Windows 8 and later)
/// is documented with — 17 bits for a 64-bit EXE and 19 for a 64-bit DLL
/// (Johnson and Miller, "Exploit Mitigation Improvements in Windows 8", Black
/// Hat USA 2012). At the 64 KiB allocation granularity that is 8 GiB and
/// 32 GiB of range, and ending at the top of the user address space they are
/// `0x7FF6_…..0x7FF8_…` and `0x7FF8_…..0x8000_…`, which is where every image
/// measured below lies. The DLL base is chosen once per boot — which is why a
/// band that was clear yesterday is not clear today — and the DLLs are packed
/// downward from it.
///
/// Measured on this host on 2026-09-23 over 242 processes and 13,225 loaded
/// modules: every EXE based at or above `0x7FF0_0000_0000` lay in
/// `0x7FF6_0AD4_0000..0x7FF7_F3DA_A000`, and every DLL there in
/// `0x7FFF_3E32_0000..0x7FFF_E9CE_7000`. The only exception was an
/// `ntoskrnl.exe` mapped as a data file at `0x7FF6_A086_0000`, inside the EXE
/// range. The modules below `0x7FF0_0000_0000` (904 rows) were images at
/// their preferred bases and files mapped by the CLR, none of them relocated
/// by ASLR.
///
/// Used by the tests to hold the preferred stack band out of this range. The
/// other 64-bit bands prefer addresses inside it, and what protects each of
/// them is written on [`AddressSpaceLayout`].
#[cfg(test)]
const WINDOWS_IMAGE_RANGE_64: (u64, u64) = (0x0000_7FF6_0000_0000, 0x0000_8000_0000_0000);
/// The synthetic TEB band, whose base is
/// [`DEFAULT_SYNTHETIC_TEB_BASE`](crate::pe_process::DEFAULT_SYNTHETIC_TEB_BASE).
const TEB_SIZE_64: u64 = SYNTHETIC_TEB_SIZE;
/// The 64-bit synthetic-PEB band, 1 MiB above the TEB's base — inside the same
/// gap between the process heap and the trampolines that the TEB sits in, and
/// where a real x64 process keeps these structures.
const PEB_BASE_64: u64 = 0x0000_7FFD_0010_0000;
/// The `VirtualAlloc` band runs from [`DEFAULT_VIRTUAL_BASE`] up to the heap —
/// 48 GiB, which is exactly the span the old `PLACEMENT_ATTEMPTS` granule count
/// covered.
const VIRTUAL_SIZE_64: u64 = DEFAULT_HEAP_BASE - DEFAULT_VIRTUAL_BASE;

/// A named, contiguous span of guest address space this crate reserves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Band {
    /// What the span is for, for an error message that names it.
    pub name: &'static str,
    /// Lowest address in the span.
    pub base: u64,
    /// Length in bytes. Never zero.
    pub size: u64,
}

impl Band {
    /// One past the last byte of the band.
    ///
    /// Every band in a layout is validated to fit under
    /// [`ProcessArchitecture::max_user_address`], so this cannot overflow for a
    /// band that came out of [`AddressSpaceLayout::for_architecture`].
    pub fn end(&self) -> u64 {
        self.base
            .checked_add(self.size)
            .expect("a validated band cannot run past the end of the address space")
    }

    /// The last addressable byte. This — not [`end`](Self::end) — is what the
    /// width check is about: a band ending exactly at `0x1_0000_0000` holds no
    /// byte that a 32-bit pointer cannot name.
    fn last_byte(&self) -> Option<u64> {
        self.base.checked_add(self.size.checked_sub(1)?)
    }
}

/// Where the stack, heap, trampolines, synthetic TEB and `VirtualAlloc` band go
/// for one guest architecture.
///
/// Build one with [`for_architecture`](Self::for_architecture), which validates
/// it. There is no way to construct an unvalidated layout from outside this
/// module, so a `AddressSpaceLayout` in hand is a layout whose invariants hold.
///
/// # What keeps each 64-bit band off the process's own memory
///
/// A band is an address this crate *prefers*; the process under analysis — a
/// dump, or an image placed at the base the host loader gave it — may already
/// hold memory there. Audited in wave 6 task BAND against the range Windows
/// loads images into (`WINDOWS_IMAGE_RANGE_64` in this module, `0x7FF6_0000_0000..0x8000_0000_0000`):
///
/// | Band | Where | In the image range? | What protects it |
/// |---|---|---|---|
/// | stack | `0x6FFF_F000_0000..0x7000_0000_0000` | no | [`with_stack_placed`](Self::with_stack_placed), run by `VMContext::new`, `WindowsEnvironment::from_process` and `remu64-tui`: the band moves down past every captured range and module (byte-exact, walked as ranges) and every mapped page, unbounded down to 4 GiB, and a process that leaves no room is an error naming the span |
/// | `VirtualAlloc` | `0x7FF0_0000_0000..0x7FFC_0000_0000` | the EXE range and the bottom of the DLL range | nothing needs to: it is a range `VirtualAlloc(NULL, …)` *searches*, page by page with `is_mapped`, and nothing is mapped until a guest asks |
/// | heap | `0x7FFC_0000_0000`, 1 MiB | the DLL range | [`with_heap_placed`](Self::with_heap_placed) (H10), run by `VMContext::new` and `WindowsEnvironment::from_process` after the stack: the stack's search, so a heap anything overlaps lands under the `VirtualAlloc` band with a `PLACEMENT_GUARD` between them (`0x7FEF_FFE0_0000` when that slot is free), below the image range; `HeapAllocator::install`'s retry (64 steps of 1 MiB up) stays as a net for memory mapped after placement, and `WindowsEnvironment::install` adopts its move into the layout or refuses a move into another band |
/// | synthetic TEB, PEB | `0x7FFD_0000_0000`, `0x7FFD_0010_0000` | the DLL range | used only by `PeProcess`, which has no other image mapped; it checks both against its own image and [`with_synthetic_bands_clear_of`](Self::with_synthetic_bands_clear_of) moves them |
/// | trampolines | `0x7FFE_0000_0000`, 64 KiB | the DLL range | [`with_trampolines_placed`](Self::with_trampolines_placed) (H10), after the heap: the same search, so the region lands under whatever covers its base; `Trampolines::install`'s retry (256 steps of 64 KiB up) stays as a net |
///
/// Only the stack was mapped with no retry at all, and it is the one that
/// failed first (wave 6 task BAND). The heap and the trampolines had a retry
/// that failed *loudly* on a boot whose DLL cluster covered their base by
/// more than its reach (64 MiB, 16 MiB), and that never told the layout where
/// it had moved them; since H10 all three are placed by one search against
/// the process, and `layout.heap()` / `layout.trampolines()` name what is
/// mapped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AddressSpaceLayout {
    architecture: ProcessArchitecture,
    stack: Band,
    heap: Band,
    teb: Band,
    peb: Band,
    trampolines: Band,
    virtual_alloc: Band,
    trampoline_slots: usize,
}

impl AddressSpaceLayout {
    /// The layout for `architecture`, validated.
    ///
    /// `Arm64` is an error and not a default: rdex emulates x86 and x86-64, and
    /// a layout is the first thing a caller would use to lay out memory for a
    /// guest it cannot then execute. Answering with the x64 band would be a
    /// plausible-looking address space for a process that will fault on its
    /// first instruction.
    pub fn for_architecture(architecture: ProcessArchitecture) -> Result<Self> {
        let layout = match architecture {
            ProcessArchitecture::X64 => Self {
                architecture,
                stack: Band {
                    name: "stack",
                    base: STACK_TOP_64 - STACK_SIZE_64,
                    size: STACK_SIZE_64,
                },
                heap: Band {
                    name: "heap",
                    base: DEFAULT_HEAP_BASE,
                    size: DEFAULT_HEAP_SIZE,
                },
                teb: Band {
                    name: "synthetic TEB",
                    base: DEFAULT_SYNTHETIC_TEB_BASE,
                    size: TEB_SIZE_64,
                },
                peb: Band {
                    name: "synthetic PEB",
                    base: PEB_BASE_64,
                    size: crate::peb::SYNTHETIC_PEB_SIZE,
                },
                trampolines: Band {
                    name: "import trampolines",
                    base: DEFAULT_TRAMPOLINE_BASE,
                    size: trampoline_region_size(DEFAULT_TRAMPOLINE_SLOTS)?,
                },
                virtual_alloc: Band {
                    name: "VirtualAlloc",
                    base: DEFAULT_VIRTUAL_BASE,
                    size: VIRTUAL_SIZE_64,
                },
                trampoline_slots: DEFAULT_TRAMPOLINE_SLOTS,
            },
            ProcessArchitecture::X86 => Self {
                architecture,
                stack: Band {
                    name: "stack",
                    base: STACK_BASE_32,
                    size: STACK_SIZE_32,
                },
                heap: Band {
                    name: "heap",
                    base: HEAP_BASE_32,
                    size: DEFAULT_HEAP_SIZE,
                },
                teb: Band {
                    name: "synthetic TEB",
                    base: TEB_BASE_32,
                    size: SYNTHETIC_TEB_SIZE,
                },
                peb: Band {
                    name: "synthetic PEB",
                    base: PEB_BASE_32,
                    size: crate::peb::SYNTHETIC_PEB_SIZE,
                },
                trampolines: Band {
                    name: "import trampolines",
                    base: TRAMPOLINE_BASE_32,
                    size: trampoline_region_size(DEFAULT_TRAMPOLINE_SLOTS)?,
                },
                virtual_alloc: Band {
                    name: "VirtualAlloc",
                    base: VIRTUAL_BASE_32,
                    size: VIRTUAL_SIZE_32,
                },
                trampoline_slots: DEFAULT_TRAMPOLINE_SLOTS,
            },
            ProcessArchitecture::Arm64 => bail!(
                "rdex has no address-space layout for ARM64: this emulator executes x86 and \
                 x86-64 only, and inventing a band for a guest whose first instruction cannot \
                 be decoded would hide that at the wrong end of the run"
            ),
        };

        layout.validate()?;
        Ok(layout)
    }

    /// The same layout with a trampoline region sized for `slots` imports.
    ///
    /// Re-validated, so a slot count whose region would run past the end of a
    /// 32-bit address space (or into the next band) is refused **here**, at the
    /// point the size is chosen, rather than at the first import whose thunk
    /// cannot hold its own address. X6's point exactly: the sizing and the band
    /// are one decision.
    pub fn with_trampoline_slots(self, slots: usize) -> Result<Self> {
        self.with_trampoline_region(self.trampolines.base, slots)
    }

    /// Validate the complete band in one step, including when a client configured
    /// an unmapped table directly before changing one of its dimensions.
    pub(crate) fn with_trampoline_region(mut self, base: u64, slots: usize) -> Result<Self> {
        self.trampolines.base = base;
        self.trampolines.size = trampoline_region_size(slots)?;
        self.trampoline_slots = slots;
        self.validate()?;
        Ok(self)
    }

    /// The same layout with the trampoline band moved to `base`.
    ///
    /// Re-validated, so an operator moving the band out from under a dump that
    /// already owns the default range cannot land it on the heap, on the stack,
    /// or past the end of a 32-bit address space.
    pub fn with_trampoline_base(mut self, base: u64) -> Result<Self> {
        self.trampolines.base = base;
        self.validate()?;
        Ok(self)
    }

    /// The same layout with the heap band moved and resized. Re-validated, for
    /// the reason on [`with_trampoline_base`](Self::with_trampoline_base).
    pub fn with_heap_region(mut self, base: u64, size: u64) -> Result<Self> {
        self.heap.base = base;
        self.heap.size = size;
        self.validate()?;
        Ok(self)
    }

    /// The same layout with the synthetic-TEB band moved to `base`.
    ///
    /// Re-validated, so a band moved out from under an image that already owns
    /// the default range cannot land on the heap, on the trampolines, on the
    /// stack, on the PEB, or past the end of a 32-bit address space.
    ///
    /// This exists — rather than only
    /// [`PeProcess::with_teb_base`](crate::PeProcess::with_teb_base), which
    /// moves the band on a process that already exists — because the case the
    /// move is *for* never produces such a process. `PeProcess` checks its
    /// bands against the image before either constructor returns, so an image
    /// whose mapped span covers the default band is refused and there is
    /// nothing left to call a mover on. The placement has to be choosable
    /// before the image is mapped, which means choosing it here and handing the
    /// layout to
    /// [`PeProcess::from_bytes_at_in_layout`](crate::PeProcess::from_bytes_at_in_layout).
    pub fn with_teb_base(mut self, base: u64) -> Result<Self> {
        self.teb.base = base;
        self.validate()?;
        Ok(self)
    }

    /// The same layout with the synthetic-PEB band moved to `base`.
    ///
    /// The sibling of [`with_teb_base`](Self::with_teb_base), for the same
    /// reason: `FS:[0x30]` names a band that a real image can be sitting on,
    /// and the only moment at which that can be corrected is before the image
    /// is mapped.
    pub fn with_peb_base(mut self, base: u64) -> Result<Self> {
        self.peb.base = base;
        self.validate()?;
        Ok(self)
    }

    /// The same layout with the synthetic TEB and PEB moved clear of an image
    /// mapped at `image_base` for `size_of_image` bytes.
    ///
    /// # Why a chooser and not a constant
    ///
    /// The 32-bit bands sit at `0x7020_0000` and `0x7030_0000` because a *real*
    /// 32-bit image is based at `0x0040_0000` or `0x1000_0000` and grows
    /// upward. A real Windows **loader** does not agree: it packs the large
    /// SysWOW64 DLLs downward from around `0x7040_0000`, so on the host
    /// `rdex/tests/pe_process_host_oracle.rs` measures, nine to eleven of the
    /// 43 modules in `remu64-coverage/samples/deep32.list` are mapped straight
    /// across those bands.
    ///
    /// *Which* modules is not a fact about the files. It is the loader's answer
    /// to where there was room, and it was measured changing between two runs
    /// **inside one session** — eleven modules, then nine, with `mshtml` and
    /// `edgehtml` landing somewhere else the second time. A replacement band
    /// written down as a constant here would be right for one run and wrong for
    /// the next, so the address is derived from this layout and this image every
    /// time it is asked for.
    ///
    /// # How the address is chosen
    ///
    /// First fit, scanning upward from the band's **current** base, over the
    /// image's span and every other band in this layout. Upward from the
    /// current base, rather than from the bottom of the address space, keeps
    /// the invented structures in the high region the layout put them in: below
    /// them is where the image under analysis and its dependencies go, and a
    /// TEB dropped at `0x0040_1000` would be clear of *this* image while
    /// sitting exactly where the next one wants to be. The result is
    /// page-aligned, clear of the other band, and under this guest's ceiling —
    /// and it is passed through `validate` before it is
    /// returned, so nothing this search gets wrong can leave the module.
    ///
    /// An image that leaves no room is an **error**, not a placement below the
    /// image: the caller is told the image's span and the ceiling that bounded
    /// the search, and can still name an address itself with
    /// [`with_teb_base`](Self::with_teb_base). For a 32-bit guest "no room"
    /// means an image covering everything from the band up to
    /// [`SHARED_USER_DATA_32`], which no real image does and no loader on this
    /// host has produced; it is refused rather than approximated, because the
    /// approximation would be an invented structure inside somebody's `.text`.
    ///
    /// An image that already clears both bands gets this layout back unchanged,
    /// which is the common case and is what makes this safe to call
    /// unconditionally.
    pub fn with_synthetic_bands_clear_of(
        mut self,
        image_base: u64,
        size_of_image: u64,
    ) -> Result<Self> {
        let Some(image_end) = image_base.checked_add(size_of_image) else {
            bail!(
                "an image at {image_base:#x} of {size_of_image:#x} bytes runs past the end of a \
                 64-bit address space, so there is no span to place a synthetic band clear of"
            );
        };
        let image = (image_base, image_end);
        self.teb.base = self.first_placement_clear_of(self.teb, image)?;
        self.peb.base = self.first_placement_clear_of(self.peb, image)?;
        self.validate()?;
        Ok(self)
    }

    /// The lowest page-aligned address at or above `moving`'s own base where
    /// `moving.size` bytes sit clear of `image` and of every other band.
    ///
    /// `moving` is matched out of [`bands`](Self::bands) by value rather than
    /// by name, so the band being placed is the only one excluded and a seventh
    /// band added to the struct becomes an obstacle without this function
    /// changing.
    fn first_placement_clear_of(&self, moving: Band, image: (u64, u64)) -> Result<u64> {
        let page = remu64::DEFAULT_PAGE_SIZE;
        let ceiling = self.synthetic_search_ceiling();

        let mut obstacles: Vec<(u64, u64)> = self
            .bands()
            .into_iter()
            .filter(|band| *band != moving)
            .map(|band| (band.base, band.end()))
            .collect();
        obstacles.push(image);
        obstacles.sort_unstable();

        // One ascending pass is enough, and only because the obstacles are
        // sorted by start: a candidate pushed past obstacle *i*'s end can never
        // fall back into an obstacle before it, since any earlier obstacle that
        // reached further would have pushed the candidate further still.
        let mut candidate = moving.base.next_multiple_of(page);
        for (start, end) in obstacles {
            let Some(candidate_end) = candidate.checked_add(moving.size) else {
                break;
            };
            if candidate < end && start < candidate_end {
                candidate = end.next_multiple_of(page);
            }
        }

        match candidate.checked_add(moving.size) {
            Some(end) if end <= ceiling => Ok(candidate),
            _ => bail!(
                "there is no room for the {} band ({:#x} bytes) between {:#x} and this guest's \
                 ceiling {ceiling:#x} once the image at {:#x}..{:#x} and every other band are \
                 out of the way; name an address explicitly if one exists",
                moving.name,
                moving.size,
                moving.base,
                image.0,
                image.1
            ),
        }
    }

    /// The same layout with the stack band set to `size` bytes below `top`.
    ///
    /// Re-validated, like every other mover here. It exists for a caller that
    /// maps a stack of its own size — `remu64-tui` maps 1 MiB, not the
    /// executor's 256 MiB — and wants that stack placed by
    /// [`with_stack_placed`](Self::with_stack_placed) rather than at a constant
    /// of its own. Both numbers must be whole pages, because the band is
    /// mapped with `MemoryTrait::map`, which asserts alignment rather than
    /// returning an error.
    pub fn with_stack(mut self, top: u64, size: u64) -> Result<Self> {
        let page = remu64::DEFAULT_PAGE_SIZE;
        if !top.is_multiple_of(page) || !size.is_multiple_of(page) || size == 0 {
            bail!(
                "a stack of {size:#x} bytes below {top:#x} is not a whole number of {page:#x}-byte pages ending on a page boundary, and MemoryTrait::map asserts that rather than returning an error"
            );
        }
        let Some(base) = top.checked_sub(size) else {
            bail!("a stack of {size:#x} bytes does not fit below {top:#x}");
        };
        self.stack.base = base;
        self.stack.size = size;
        self.validate()?;
        Ok(self)
    }

    /// The same layout with the stack moved down, if it has to be, clear of
    /// everything `process` says it holds and everything `is_mapped` answers
    /// `true` for, and of every other band.
    ///
    /// This is the one statement of where a guest's stack goes.
    /// `VMContext::new` calls it over the memory it builds,
    /// [`WindowsEnvironment::from_process`](crate::WindowsEnvironment::from_process)
    /// over the memory it asks the process for, and `remu64-tui` over its
    /// engine's — so the band the executor maps, the band the `FS:[0]` chain
    /// is bounded by, and the band a trace runs on are one band.
    ///
    /// # Why the stack is placed and not only preferred
    ///
    /// Wave 6 task BAND. The stack is the one band this crate maps into a
    /// process's address space the moment a `VMContext` exists, before the
    /// caller has asked for anything — and it used to be mapped at a constant,
    /// with no retry. The constant was inside the range Windows loads DLLs
    /// into, and on the boot of 2026-09-23 four system DLLs sat in it, so every
    /// executor over a process holding them was refused. Moving the constant
    /// fixes the case measured; placing the band against the memory that is
    /// actually there fixes the class, because no fixed address is clear in
    /// every process (a JIT reserves where it likes).
    ///
    /// # What counts as occupied, and how the address is chosen
    ///
    /// The process's own account first: its
    /// [`captured_ranges`](crate::ProcessTrait::captured_ranges) and its
    /// modules' spans, **byte-exact**. A dump's captured range need not start
    /// on a page, and one that starts and ends inside a page is invisible to a
    /// question about the page's first byte — so the search steps the top
    /// down to the range's start rounded down to a page, and the stack never
    /// shares a page with it. These are walked as ranges, so a process with a
    /// thousand sparse regions costs a thousand steps, not a step per page
    /// between them (fix round 1: a page-by-page walk asked 4,259,840
    /// questions to get past 128 regions one page each).
    ///
    /// Then `is_mapped`, a page at a time, over the one candidate the ranges
    /// leave — for a process whose account is incomplete (the trait's default
    /// `captured_ranges` is empty). Every page is asked about at most once, so
    /// when the account is complete this costs one stack's worth of pages.
    ///
    /// Downward from the band's current top: a range or a mapped page puts the
    /// top under it, and another band puts it at that band's base. Downward,
    /// because the preferred top is chosen clear of the image range (64-bit)
    /// or under `SharedUserData` (32-bit), and moving up would walk towards the
    /// thing it was chosen to avoid.
    ///
    /// The search stops at a floor — 4 GiB for a 64-bit guest (so no stack
    /// address survives truncation to 32 bits), just above
    /// [`TYPICAL_IMAGE_BASE_32`] for a 32-bit one — and a process that leaves
    /// no room above it is an **error** naming the band, the span searched and
    /// the floor, never a stack mapped over something. The result goes through
    /// `validate` before it is returned.
    ///
    /// A band nothing is in comes back unchanged, which is the common case and
    /// what makes this safe to call unconditionally.
    pub fn with_stack_placed(
        self,
        process: &dyn crate::ProcessTrait,
        is_mapped: impl Fn(u64) -> bool,
    ) -> Result<Self> {
        self.with_stack_clear_of(&occupied_by(process), is_mapped)
    }

    /// [`with_stack_placed`](Self::with_stack_placed) over an explicit list of
    /// occupied `(start, end)` ranges rather than a process's. The layout's
    /// other bands are added to the list, and the search is
    /// [`highest_free_top`].
    pub(crate) fn with_stack_clear_of(
        self,
        occupied: &[(u64, u64)],
        is_mapped: impl Fn(u64) -> bool,
    ) -> Result<Self> {
        self.with_band_clear_of(PlacedBand::Stack, occupied, is_mapped)
    }

    /// The same layout with the heap moved down, if it has to be, clear of
    /// everything `process` says it holds, everything `is_mapped` answers
    /// `true` for, and every other band — the search
    /// [`with_stack_placed`](Self::with_stack_placed) runs for the stack, run
    /// for the heap (H10 in `docs/plans/hardening.md`).
    ///
    /// # Why the heap is placed and not only retried
    ///
    /// The 64-bit heap prefers `0x7FFC_0000_0000`, inside the range Windows
    /// loads 64-bit DLLs into, whose base is chosen once per boot. Until H10
    /// the only thing between it and a dump's DLL cluster was
    /// `HeapAllocator::install`'s retry — 64 steps of one heap size (1 MiB)
    /// upward — which asks the engine and not this layout: a cluster covering
    /// more than 64 MiB from the base made `install_windows_environment`
    /// refuse, and a retry that succeeded left `layout.heap()` naming a band
    /// the heap was not in. At 32 bits the same retry walked from
    /// `0x7000_0000` into the synthetic TEB's band two steps up. The retry
    /// stays in `install`, as a net under this placement rather than as the
    /// placement.
    ///
    /// # Where it goes
    ///
    /// Down from the band's current top, stepping over captured ranges and
    /// modules (byte-exact, walked as ranges), mapped pages, and every other
    /// band, keeping `PLACEMENT_GUARD` under any band above it — so a 64-bit
    /// heap that anything overlaps, by as little as a byte, lands under the
    /// `VirtualAlloc` band, below the whole range Windows puts images in, and
    /// a 32-bit one lands under whatever covers `0x7000_0000`, never in the
    /// TEB, PEB or trampoline band above it. The floor is the stack's: 4 GiB
    /// for a 64-bit guest, just above [`TYPICAL_IMAGE_BASE_32`] for a 32-bit
    /// one; a process that leaves no room is an error naming the band and the
    /// floor. A heap whose size is not whole pages is searched for as the
    /// whole pages it touches, so nothing shares a page with it.
    ///
    /// A band nothing is in comes back unchanged, which is the common case.
    /// `GetProcessHeap` returns the base this chooses, because
    /// [`WindowsEnvironment`](crate::WindowsEnvironment) builds its heap from
    /// the layout.
    pub fn with_heap_placed(
        self,
        process: &dyn crate::ProcessTrait,
        is_mapped: impl Fn(u64) -> bool,
    ) -> Result<Self> {
        self.with_heap_clear_of(&occupied_by(process), is_mapped)
    }

    /// [`with_heap_placed`](Self::with_heap_placed) over an explicit list of
    /// occupied ranges.
    pub(crate) fn with_heap_clear_of(
        self,
        occupied: &[(u64, u64)],
        is_mapped: impl Fn(u64) -> bool,
    ) -> Result<Self> {
        self.with_band_clear_of(PlacedBand::Heap, occupied, is_mapped)
    }

    /// The same layout with the import trampolines moved down, if they have
    /// to be, clear of the process and of every other band: the sibling of
    /// [`with_heap_placed`](Self::with_heap_placed), for the region
    /// `Trampolines::install` used to protect alone with 256 steps of one
    /// region (64 KiB) upward — 16 MiB of DLL cluster from
    /// `0x7FFE_0000_0000` was enough to refuse the environment. The same
    /// search, floor and refusal; at 32 bits the region lands under whatever
    /// covers `0x7040_0000`, never in the PEB, TEB or heap band below it.
    pub fn with_trampolines_placed(
        self,
        process: &dyn crate::ProcessTrait,
        is_mapped: impl Fn(u64) -> bool,
    ) -> Result<Self> {
        self.with_trampolines_clear_of(&occupied_by(process), is_mapped)
    }

    /// [`with_trampolines_placed`](Self::with_trampolines_placed) over an
    /// explicit list of occupied ranges.
    pub(crate) fn with_trampolines_clear_of(
        self,
        occupied: &[(u64, u64)],
        is_mapped: impl Fn(u64) -> bool,
    ) -> Result<Self> {
        self.with_band_clear_of(PlacedBand::Trampolines, occupied, is_mapped)
    }

    /// The stack, the heap and the trampolines, placed in that order against
    /// one account of the process. `VMContext::new` and
    /// [`WindowsEnvironment::from_process`](crate::WindowsEnvironment::from_process)
    /// both run this, so the two cannot place differently. Each placement sees
    /// the ones before it as bands to step over.
    pub(crate) fn with_bands_placed(
        self,
        process: &dyn crate::ProcessTrait,
        is_mapped: impl Fn(u64) -> bool,
    ) -> Result<Self> {
        let occupied = occupied_by(process);
        self.with_stack_clear_of(&occupied, &is_mapped)
            .context("placing the guest stack clear of the process's own memory")?
            .with_heap_clear_of(&occupied, &is_mapped)
            .context("placing the guest heap clear of the process's own memory")?
            .with_trampolines_clear_of(&occupied, &is_mapped)
            .context("placing the import trampolines clear of the process's own memory")
    }

    /// The one search behind every `with_*_placed`: the band `which` names,
    /// moved down to the highest top [`highest_free_top`] finds at or under
    /// its current one, over `occupied` plus every other band, and no lower
    /// than [`placement_floor`](Self::placement_floor).
    fn with_band_clear_of(
        mut self,
        which: PlacedBand,
        occupied: &[(u64, u64)],
        is_mapped: impl Fn(u64) -> bool,
    ) -> Result<Self> {
        let band = *self.band_mut(which);
        // Whole pages: `highest_free_top` wants them, and a band that ends
        // inside a page must not share that page with anything.
        let size = band.size.next_multiple_of(remu64::DEFAULT_PAGE_SIZE);
        let floor = self.placement_floor();
        let preferred_top = band.base.saturating_add(size);
        let mut obstacles: Vec<(u64, u64)> = self
            .bands()
            .into_iter()
            .filter(|other| *other != band)
            // Every other band reaches `PLACEMENT_GUARD` further down, so a
            // band moved under it ends that far short of it (H10 fix round 1,
            // M1). No preferred placement has another band that close above
            // it, so a band nothing is in still stays where it was.
            .map(|other| (other.base.saturating_sub(PLACEMENT_GUARD), other.end()))
            .collect();
        obstacles.extend_from_slice(occupied);

        let Some(top) = highest_free_top(preferred_top, size, floor, &obstacles, is_mapped) else {
            bail!(
                "there is no room for the {} band ({size:#x} bytes) between the floor {floor:#x} and {preferred_top:#x}: every candidate below the preferred top overlaps memory the process already has or another band",
                band.name
            );
        };
        self.band_mut(which).base = top - size;
        self.validate()?;
        Ok(self)
    }

    /// The base of a `size`-byte region below the stack band, clear of the
    /// process, of every band and of every mapped page, by the search the
    /// placed bands use ([`highest_free_top`], keeping [`PLACEMENT_GUARD`]
    /// under every band, no lower than the placement floor). Task R21: the
    /// function probe's scratch arena, which is not a band of the layout (a
    /// seventh band would change [`bands`](Self::bands)' public shape) but
    /// is placed by the same rule.
    #[cfg_attr(
        not(feature = "emulate"),
        expect(dead_code, reason = "only the function probe places an arena")
    )]
    pub(crate) fn free_region_below_bands(
        &self,
        process: &dyn crate::ProcessTrait,
        size: u64,
        is_mapped: impl Fn(u64) -> bool,
    ) -> Result<u64> {
        let size = size.next_multiple_of(remu64::DEFAULT_PAGE_SIZE);
        let floor = self.placement_floor();
        let preferred_top = self.stack.base.saturating_sub(PLACEMENT_GUARD);
        let mut obstacles: Vec<(u64, u64)> = self
            .bands()
            .into_iter()
            .map(|band| (band.base.saturating_sub(PLACEMENT_GUARD), band.end()))
            .collect();
        obstacles.extend(occupied_by(process));
        let Some(top) = highest_free_top(preferred_top, size, floor, &obstacles, is_mapped) else {
            bail!(
                "there is no room for a {size:#x}-byte region between the floor {floor:#x} and {preferred_top:#x}, below the stack band"
            );
        };
        Ok(top - size)
    }

    /// The other band whose base lies less than [`PLACEMENT_GUARD`] above the
    /// end of `band`, if there is one — a band that `band` would sit flush
    /// against, or nearly so. [`validate`](Self::validate) checks overlap
    /// only; this is the guard the placement search keeps, stated as a check,
    /// for a move the search did not choose (`WindowsEnvironment::install`
    /// adopting where its retry put a band, H10 fix round 2).
    pub(crate) fn band_inside_the_guard_above(&self, band: Band) -> Option<Band> {
        self.bands().into_iter().find(|other| {
            *other != band && other.base >= band.end() && other.base - band.end() < PLACEMENT_GUARD
        })
    }

    /// The field behind `which`.
    fn band_mut(&mut self, which: PlacedBand) -> &mut Band {
        match which {
            PlacedBand::Stack => &mut self.stack,
            PlacedBand::Heap => &mut self.heap,
            PlacedBand::Trampolines => &mut self.trampolines,
        }
    }

    /// The lowest address a placed band — the stack, the heap or the
    /// trampolines — may start at: 4 GiB for a 64-bit guest, so no address in
    /// them survives truncation to 32 bits, and one page above
    /// [`TYPICAL_IMAGE_BASE_32`] for a 32-bit one, which is what
    /// [`validate`](Self::validate) requires of every band.
    fn placement_floor(&self) -> u64 {
        match self.architecture {
            ProcessArchitecture::X86 => TYPICAL_IMAGE_BASE_32 + remu64::DEFAULT_PAGE_SIZE,
            ProcessArchitecture::X64 | ProcessArchitecture::Arm64 => STACK_FLOOR_64,
        }
    }

    /// The exclusive upper bound
    /// [`first_placement_clear_of`](Self::first_placement_clear_of) searches
    /// below.
    ///
    /// Stated once, from the same two rules [`validate`](Self::validate)
    /// enforces — the width a guest pointer has, and, at 32 bits,
    /// [`SHARED_USER_DATA_32`], which the kernel maps — so the search cannot
    /// propose a placement `validate` would then refuse.
    fn synthetic_search_ceiling(&self) -> u64 {
        let hardware = self.architecture.max_user_address().saturating_add(1);
        match self.architecture {
            ProcessArchitecture::X86 => hardware.min(SHARED_USER_DATA_32),
            ProcessArchitecture::X64 | ProcessArchitecture::Arm64 => hardware,
        }
    }

    /// Which guest this layout is for.
    pub fn architecture(&self) -> ProcessArchitecture {
        self.architecture
    }

    /// Every band, in one place.
    ///
    /// The whole-layout invariants are checked over this, so adding a band to
    /// the struct and to this array is all it takes to bring it under them.
    pub fn bands(&self) -> [Band; 6] {
        [
            self.virtual_alloc,
            self.heap,
            self.teb,
            self.peb,
            self.trampolines,
            self.stack,
        ]
    }

    /// The call stack: `[base, base + size)`.
    pub fn stack(&self) -> Band {
        self.stack
    }

    /// The **top** of the stack, which is what
    /// [`FunctionExecutor::stack_base`](crate::FunctionExecutor) means by that
    /// name and what [`VMContext::setup_stack`](crate::VMContext) takes.
    pub fn stack_top(&self) -> u64 {
        self.stack.end()
    }

    /// The heap `RtlAllocateHeap` serves out of.
    pub fn heap(&self) -> Band {
        self.heap
    }

    /// Where a synthetic TEB goes for a process source that has to invent one.
    pub fn teb(&self) -> Band {
        self.teb
    }

    /// Where the fields `winapi` reads sit *inside* a TEB of this guest's
    /// architecture.
    ///
    /// The band above says where the TEB is; this says what shape it has, and
    /// the two come from one architecture on purpose. `TEB.LastErrorValue` is
    /// at `+0x68` in a 64-bit TEB and `+0x34` in a 32-bit one, and each offset
    /// names a live field in the other — so a right band with the wrong shape
    /// reads a real number that is not the one asked for. Stage 6.3 is exactly
    /// that failure.
    pub fn teb_fields(&self) -> crate::teb_worlds::TebLayout {
        crate::teb_worlds::TebLayout::for_architecture(self.architecture)
            .expect("a validated layout's architecture is one rdex has a TEB layout for")
    }

    /// Where the synthetic PEB goes for that same process source.
    ///
    /// Production item **X8**: the PEB's *placement* is taken from here rather
    /// than from a constant beside `PeProcess`, so a 32-bit guest gets a PEB
    /// pointer it can hold in the four bytes `FS:[0x30]` gives it. A band above
    /// 4 GiB would not be a wrong answer but a truncated pointer, which is the
    /// failure this whole module exists to make impossible rather than loud.
    pub fn peb(&self) -> Band {
        self.peb
    }

    /// The page of `INT3` emulated imports live on.
    pub fn trampolines(&self) -> Band {
        self.trampolines
    }

    /// How many import slots [`trampolines`](Self::trampolines) is sized for.
    pub fn trampoline_slots(&self) -> usize {
        self.trampoline_slots
    }

    /// The band `VirtualAlloc(NULL, …)` searches for room.
    pub fn virtual_alloc(&self) -> Band {
        self.virtual_alloc
    }

    /// The address a call this crate makes "returns to".
    ///
    /// [`FunctionExecutor`](crate::FunctionExecutor) writes this into the
    /// callee's return-address slot and stops the run when execution reaches
    /// it. Nothing is ever mapped there: it is a sentinel, and reaching it is
    /// how the run ends rather than an address any instruction is fetched from.
    ///
    /// It is part of the layout because it is the one synthesised address whose
    /// width the guest itself has to hold. A 32-bit callee's `ret` pops **four
    /// bytes**, so the 64-bit sentinel arrives at EIP as its own truncated low
    /// half — `0x0000_0000` — which is not the stop address, and the run
    /// carries on executing whatever is mapped at zero instead of finishing.
    /// That is the same truncation argument the bands above are built on, one
    /// address further out.
    ///
    /// The 32-bit value sits above [`SHARED_USER_DATA_32`] and so above every
    /// band, in the last page a 32-bit pointer can name; the 64-bit value is
    /// the non-canonical constant `execute_function` has always used.
    pub fn return_sentinel(&self) -> u64 {
        match self.architecture {
            ProcessArchitecture::X64 => RETURN_SENTINEL_64,
            ProcessArchitecture::X86 => RETURN_SENTINEL_32,
            // Unreachable: `for_architecture` refuses ARM64, so no layout with
            // that architecture can exist. Kept as an arm of its own rather
            // than folded into the 64-bit one so that a fourth architecture is
            // a compile error here and not a silent 64-bit sentinel.
            ProcessArchitecture::Arm64 => {
                unreachable!("AddressSpaceLayout::for_architecture refuses ARM64")
            }
        }
    }

    /// Check every invariant that makes this a usable address space.
    ///
    /// Deliberately written over [`bands`](Self::bands) rather than over the
    /// named fields: a sixth band added to the struct and to that array is
    /// covered without this function changing.
    fn validate(&self) -> Result<()> {
        let page = remu64::DEFAULT_PAGE_SIZE;
        let ceiling = self.architecture.max_user_address();

        let mut bands = self.bands();
        for band in bands {
            if band.size == 0 {
                bail!(
                    "the {} band is empty, so nothing can be mapped in it",
                    band.name
                );
            }
            if !band.base.is_multiple_of(page) {
                bail!(
                    "the {} band starts at {:#x}, which is not a multiple of the {page:#x}-byte \
                     page: MemoryTrait::map asserts alignment rather than returning an error, so \
                     this would abort the process instead of being reported",
                    band.name,
                    band.base
                );
            }
            // The whole point of the 32-bit layout, and the reason this is
            // asserted on the last *byte* rather than on the base: a band whose
            // base fits and whose end does not is a band whose last trampoline
            // is a truncated pointer.
            let Some(last) = band.last_byte().filter(|last| *last <= ceiling) else {
                bail!(
                    "the {} band runs from {:#x} for {:#x} bytes, past the highest address a \
                     {}-bit guest can name ({ceiling:#x})",
                    band.name,
                    band.base,
                    band.size,
                    self.architecture.pointer_width_bits()
                );
            };
            debug_assert!(last >= band.base);

            if self.architecture == ProcessArchitecture::X86 {
                if band.base <= TYPICAL_IMAGE_BASE_32 {
                    bail!(
                        "the {} band starts at {:#x}, at or below the conventional 32-bit image \
                         base {TYPICAL_IMAGE_BASE_32:#x} — that is where the image under analysis \
                         goes",
                        band.name,
                        band.base
                    );
                }
                if last >= SHARED_USER_DATA_32 {
                    bail!(
                        "the {} band reaches {last:#x}, at or above SharedUserData \
                         ({SHARED_USER_DATA_32:#x}), which the kernel maps and a 32-bit process \
                         does not own",
                        band.name
                    );
                }
            }
        }

        bands.sort_by_key(|band| band.base);
        for pair in bands.windows(2) {
            let (lower, upper) = (pair[0], pair[1]);
            if lower.end() > upper.base {
                bail!(
                    "the {} band ({:#x}..{:#x}) overlaps the {} band ({:#x}..{:#x})",
                    lower.name,
                    lower.base,
                    lower.end(),
                    upper.name,
                    upper.base,
                    upper.end()
                );
            }
        }

        let needed = trampoline_region_size(self.trampoline_slots)?;
        if self.trampolines.size < needed {
            bail!(
                "the trampoline band is {:#x} bytes but {} slots at a {TRAMPOLINE_STRIDE}-byte \
                 stride need {needed:#x}",
                self.trampolines.size,
                self.trampoline_slots
            );
        }

        Ok(())
    }
}

/// The bands [`AddressSpaceLayout`] places against the process rather than
/// only preferring: the three it maps into a process's address space itself.
/// The synthetic TEB and PEB are not here — they are used only by `PeProcess`,
/// which moves them with
/// [`with_synthetic_bands_clear_of`](AddressSpaceLayout::with_synthetic_bands_clear_of)
/// before its image is mapped — nor is the `VirtualAlloc` band, which is a
/// range searched page by page and not a region mapped whole.
#[derive(Debug, Clone, Copy)]
enum PlacedBand {
    Stack,
    Heap,
    Trampolines,
}

/// Unmapped space a placed band keeps between its end and the base of any
/// other band above it: 1 MiB.
///
/// # Why there is one
///
/// The search moves a band down to the highest free top, and the highest
/// free top under another band is that band's base. For the 64-bit heap that
/// band is `VirtualAlloc`'s, whose base is the **first** address
/// `VirtualAlloc(NULL, …)` hands out — so a displaced heap sat flush against
/// the guest's first live allocation, and a write that ran off the heap's end
/// landed in a block instead of faulting on unmapped memory. At its preferred
/// place the heap has nothing mapped above it; the gap keeps that true after
/// a move (H10 fix round 1, M1).
///
/// # Why 1 MiB
///
/// It is the gap the 32-bit layout already leaves between every pair of its
/// bands, and it is one default heap: an overrun would have to be as long as
/// the heap itself to cross it. It is also exactly the step of
/// `HeapAllocator::install`'s retry, so the net's first step off a displaced
/// heap lands in the gap, not in the `VirtualAlloc` band. It applies to every
/// placed band and every band above it — one rule rather than a special
/// case — and costs 1 MiB of address space only when a band has moved.
pub(crate) const PLACEMENT_GUARD: u64 = 0x10_0000;

/// What `process` says it holds: its
/// [`captured_ranges`](crate::ProcessTrait::captured_ranges) and its modules'
/// spans, as byte-exact half-open `(start, end)` ranges.
fn occupied_by(process: &dyn crate::ProcessTrait) -> Vec<(u64, u64)> {
    let mut occupied = process.captured_ranges();
    occupied.extend(process.list_modules().iter().map(|module| {
        (
            module.base_address,
            module.base_address.saturating_add(module.size),
        )
    }));
    occupied
}

/// The highest page-aligned `top` at or below `preferred_top` such that
/// `top - size .. top` stays at or above `floor`, overlaps none of `occupied`
/// (byte-exact, half-open `(start, end)` ranges, in any order, nesting or
/// overlapping allowed), and holds no page `is_mapped` answers `true` for —
/// or `None` if there is none.
///
/// This is the search behind
/// [`AddressSpaceLayout::with_stack_placed`] (and, since H10,
/// [`with_heap_placed`](AddressSpaceLayout::with_heap_placed) and
/// [`with_trampolines_placed`](AddressSpaceLayout::with_trampolines_placed)),
/// public so that a caller with
/// its own idea of what is occupied can ask the same question: `remu64-tui`
/// uses it to suggest a free top when a configured one collides, over the
/// dump's memory alone (wave 6 task BAND, fix round 2).
///
/// # How
///
/// Downward from `preferred_top` rounded down to a page. The ranges are sorted
/// by start with a running maximum of their ends, so "does anything starting
/// below the top reach into the candidate" is one binary search; when it
/// does, the top steps to the start of the last range starting below it,
/// rounded down to a page. That is always progress, and never skips a legal
/// candidate: any higher top still overlaps the range that reaches in, which
/// starts no higher. Cost is O(ranges · log ranges) for the ranges. Only the
/// candidate the ranges leave is asked about page by page, top down, and a
/// mapped page puts the top at that page; every page is asked about at most
/// once. `size` must be a whole number of pages.
pub fn highest_free_top(
    preferred_top: u64,
    size: u64,
    floor: u64,
    occupied: &[(u64, u64)],
    is_mapped: impl Fn(u64) -> bool,
) -> Option<u64> {
    let page = remu64::DEFAULT_PAGE_SIZE;
    let mut ranges: Vec<(u64, u64)> = occupied
        .iter()
        .copied()
        .filter(|(start, end)| start < end)
        .collect();
    ranges.sort_unstable();
    let reach: Vec<u64> = ranges
        .iter()
        .scan(0u64, |furthest, &(_, end)| {
            *furthest = (*furthest).max(end);
            Some(*furthest)
        })
        .collect();

    let mut top = preferred_top / page * page;
    loop {
        let low = top.checked_sub(size).filter(|low| *low >= floor)?;
        let starting_below = ranges.partition_point(|&(start, _)| start < top);
        if starting_below > 0 && reach[starting_below - 1] > low {
            top = ranges[starting_below - 1].0 / page * page;
            continue;
        }
        // Topmost mapped page in `[low, top)`, asked from the top down so the
        // first one found is the one the next candidate must sit under.
        match (low / page..top.div_ceil(page))
            .rev()
            .map(|index| index * page)
            .find(|&candidate| is_mapped(candidate))
        {
            Some(mapped) => top = mapped,
            None => return Some(top),
        }
    }
}

/// Bytes `slots` trampolines occupy, rounded up to a whole page the way
/// [`Trampolines::with_slots`](crate::winapi::Trampolines::with_slots) rounds.
///
/// The backing's byte count is a host `usize`. Check both the multiplication
/// and page rounding in that width before handing the span to guest validation.
fn trampoline_region_size(slots: usize) -> Result<u64> {
    let page = remu64::DEFAULT_PAGE_SIZE as usize;
    let bytes = slots
        .checked_mul(TRAMPOLINE_STRIDE as usize)
        .and_then(|n| n.checked_next_multiple_of(page))
        .context("trampoline slot count exceeds the host's page-aligned byte range")?;
    Ok(bytes.max(page) as u64)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slot_sizing_matches_wide_arithmetic_at_host_page_boundaries() {
        let page = u128::from(remu64::DEFAULT_PAGE_SIZE);
        let stride = u128::from(TRAMPOLINE_STRIDE);
        let per_page = (page / stride) as usize;
        let last_page = (usize::MAX / page as usize) * per_page;
        for slots in [
            0,
            1,
            per_page - 1,
            per_page,
            per_page + 1,
            last_page - 1,
            last_page,
            last_page + 1,
            usize::MAX,
        ] {
            let wide = (slots as u128 * stride).div_ceil(page).max(1) * page;
            let expected = usize::try_from(wide).ok().map(|n| n as u64);
            assert_eq!(
                trampoline_region_size(slots).ok(),
                expected,
                "{slots} slots"
            );
        }
        for layout in layouts() {
            assert!(layout.with_trampoline_slots(usize::MAX).is_err());
        }
    }

    fn layouts() -> [AddressSpaceLayout; 2] {
        [
            AddressSpaceLayout::for_architecture(ProcessArchitecture::X64).unwrap(),
            AddressSpaceLayout::for_architecture(ProcessArchitecture::X86).unwrap(),
        ]
    }

    /// The invariant that makes the whole module worth having, asserted over
    /// `bands()` so a band added later is covered without editing this.
    #[test]
    fn a_32_bit_layout_puts_nothing_above_4_gib() {
        let layout = AddressSpaceLayout::for_architecture(ProcessArchitecture::X86).unwrap();
        for band in layout.bands() {
            assert!(
                band.end() <= 0x1_0000_0000,
                "the {} band runs to {:#x}; every byte of a 32-bit layout must be nameable by a \
                 32-bit pointer, or the guest stores a truncated one",
                band.name,
                band.end()
            );
        }
    }

    /// The 32-bit band's two boundaries, from the plan: below `SharedUserData`
    /// and above a typical image base.
    #[test]
    fn the_32_bit_bands_sit_between_a_typical_image_base_and_shared_user_data() {
        let layout = AddressSpaceLayout::for_architecture(ProcessArchitecture::X86).unwrap();
        for band in layout.bands() {
            assert!(
                band.base > TYPICAL_IMAGE_BASE_32,
                "the {} band at {:#x} is at or below the conventional image base",
                band.name,
                band.base
            );
            assert!(
                band.end() <= SHARED_USER_DATA_32,
                "the {} band reaches {:#x}, into SharedUserData",
                band.name,
                band.end()
            );
        }
    }

    #[test]
    fn no_band_overlaps_another_in_any_layout() {
        for layout in layouts() {
            let mut bands = layout.bands();
            bands.sort_by_key(|band| band.base);
            for pair in bands.windows(2) {
                assert!(
                    pair[0].end() <= pair[1].base,
                    "{:?}: {} ({:#x}..{:#x}) overlaps {} ({:#x}..{:#x})",
                    layout.architecture(),
                    pair[0].name,
                    pair[0].base,
                    pair[0].end(),
                    pair[1].name,
                    pair[1].base,
                    pair[1].end()
                );
            }
        }
    }

    #[test]
    fn every_band_is_reachable_at_its_own_width_and_page_aligned() {
        for layout in layouts() {
            let ceiling = layout.architecture().max_user_address();
            for band in layout.bands() {
                assert!(band.size > 0, "the {} band is empty", band.name);
                assert!(
                    band.base.is_multiple_of(remu64::DEFAULT_PAGE_SIZE),
                    "the {} band starts at {:#x}, which MemoryTrait::map would assert on",
                    band.name,
                    band.base
                );
                assert!(
                    band.end() - 1 <= ceiling,
                    "the {} band's last byte {:#x} is past {:?}'s ceiling {ceiling:#x}",
                    band.name,
                    band.end() - 1,
                    layout.architecture()
                );
            }
        }
    }

    /// X6: the trampoline region's *size* and its *place* are one decision. A
    /// slot count is only correct if the last slot's address still fits.
    #[test]
    fn the_last_trampoline_slot_is_addressable_at_the_guests_width() {
        for layout in layouts() {
            let last_slot = layout.trampolines().base
                + (layout.trampoline_slots() as u64 - 1) * TRAMPOLINE_STRIDE;
            assert!(
                last_slot <= layout.architecture().max_user_address(),
                "{:?}: the last of {} trampoline slots is at {last_slot:#x}",
                layout.architecture(),
                layout.trampoline_slots()
            );
            assert!(
                last_slot < layout.trampolines().end(),
                "{:?}: the trampoline band is too small for its own slot count",
                layout.architecture()
            );
        }
    }

    /// The measured default — 4096, because 62 of 101 sample binaries exceeded
    /// 256 — must fit the 32-bit band, which is the whole of X6's point.
    #[test]
    fn the_measured_default_slot_count_fits_the_32_bit_band() {
        let layout = AddressSpaceLayout::for_architecture(ProcessArchitecture::X86).unwrap();
        assert_eq!(layout.trampoline_slots(), DEFAULT_TRAMPOLINE_SLOTS);
        assert_eq!(layout.trampoline_slots(), 4096);
    }

    /// Growing the region is checked where the number is chosen, not at the
    /// first thunk that cannot hold its own address.
    #[test]
    fn a_trampoline_region_that_would_leave_the_32_bit_band_is_refused_when_it_is_sized() {
        let layout = AddressSpaceLayout::for_architecture(ProcessArchitecture::X86).unwrap();

        // Room to grow: the band has headroom above 4096 slots.
        assert!(layout.with_trampoline_slots(8192).is_ok());

        // A slot count whose region walks into the next band up.
        let error = layout
            .with_trampoline_slots(0x0100_0000)
            .expect_err("a 256 MiB trampoline region does not fit between the bands");
        let message = error.to_string();
        assert!(
            message.contains("trampoline"),
            "the refusal must name the band, but said: {message}"
        );
    }

    /// The 64-bit layout is the addresses rdex has always used. If one of them
    /// moves, it moves here and in the module that owns the constant at the
    /// same time — which is the point of reading them rather than copying them.
    #[test]
    fn the_64_bit_layout_is_the_one_rdex_already_had() {
        let layout = AddressSpaceLayout::for_architecture(ProcessArchitecture::X64).unwrap();
        // The one that moved: `0x7FFF_F000_0000` until wave 6 task BAND, which
        // was inside the range Windows loads DLLs into.
        assert_eq!(layout.stack_top(), 0x0000_7000_0000_0000);
        assert_eq!(layout.stack().size, 0x1000_0000);
        assert_eq!(layout.heap().base, DEFAULT_HEAP_BASE);
        assert_eq!(layout.heap().size, DEFAULT_HEAP_SIZE);
        assert_eq!(layout.trampolines().base, DEFAULT_TRAMPOLINE_BASE);
        assert_eq!(layout.virtual_alloc().base, DEFAULT_VIRTUAL_BASE);
        assert_eq!(
            layout.teb().base,
            crate::pe_process::DEFAULT_SYNTHETIC_TEB_BASE
        );
    }

    /// X8: the PEB is a band like the others, so the whole-layout invariants
    /// above already cover it — that it is page-aligned, that it overlaps
    /// nothing, and (the one that matters) that a 32-bit guest can name every
    /// byte of it. This only pins that it is *in* `bands()`, because a band the
    /// struct has and the array does not is a band nothing checks.
    #[test]
    fn the_synthetic_peb_is_one_of_the_bands_the_invariants_run_over() {
        for layout in layouts() {
            let peb = layout.peb();
            assert!(
                layout.bands().contains(&peb),
                "{:?}: the PEB band is not in bands(), so no invariant covers it",
                layout.architecture()
            );
            assert_eq!(peb.size, crate::peb::SYNTHETIC_PEB_SIZE);
            assert!(
                peb.base >= layout.teb().end(),
                "{:?}: the PEB is expected above the TEB it hangs off",
                layout.architecture()
            );
        }
    }

    /// The common case, and the reason
    /// [`AddressSpaceLayout::with_synthetic_bands_clear_of`] is safe to call
    /// without first asking whether it is needed: an image that already clears
    /// both bands moves neither.
    ///
    /// If this were not true the chooser could not be called unconditionally,
    /// and a caller would have to re-implement the overlap test to decide
    /// whether to call it — which is the test that was wrong to begin with.
    #[test]
    fn an_image_clear_of_both_bands_leaves_the_layout_exactly_as_it_was() {
        let layout = AddressSpaceLayout::for_architecture(ProcessArchitecture::X86).unwrap();
        let moved = layout
            .with_synthetic_bands_clear_of(TYPICAL_IMAGE_BASE_32, 0x0010_0000)
            .expect("an image at the conventional base is clear of both synthetic bands");
        assert_eq!(
            moved, layout,
            "an image that overlaps nothing must not move anything"
        );
    }

    /// **The rescue direction, which had no test at all before production item
    /// 79.** An image mapped straight across both bands — which is what the
    /// WoW64 loader does to the large SysWOW64 DLLs — gets bands that clear it,
    /// clear each other, and clear every *other* band as well.
    ///
    /// The last of those three is the one a naive implementation gets wrong:
    /// stepping over the image alone would drop the TEB on the trampoline band
    /// at `0x7040_0000`, and the first import bound would then be written into
    /// the TEB.
    #[test]
    fn a_rescued_band_steps_over_every_other_band_and_not_only_the_image() {
        let layout = AddressSpaceLayout::for_architecture(ProcessArchitecture::X86).unwrap();
        // Covers the TEB band, the PEB band and the gap between them, and stops
        // exactly where the trampolines begin.
        let (image_base, image_end) = (layout.teb().base, layout.trampolines().base);
        let moved = layout
            .with_synthetic_bands_clear_of(image_base, image_end - image_base)
            .expect("there is room above the trampolines for both bands");

        for band in [moved.teb(), moved.peb()] {
            assert!(
                band.base >= image_end || band.end() <= image_base,
                "the {} band at {:#x}..{:#x} is still inside the image at {image_base:#x}..\
                 {image_end:#x}",
                band.name,
                band.base,
                band.end()
            );
            for other in layout.bands() {
                if other == layout.teb() || other == layout.peb() {
                    continue;
                }
                assert!(
                    band.base >= other.end() || band.end() <= other.base,
                    "the rescued {} band at {:#x}..{:#x} lands on the {} band at {:#x}..{:#x}",
                    band.name,
                    band.base,
                    band.end(),
                    other.name,
                    other.base,
                    other.end()
                );
            }
        }
        assert!(
            moved.teb().end() <= moved.peb().base || moved.peb().end() <= moved.teb().base,
            "the rescued TEB {:#x}..{:#x} and PEB {:#x}..{:#x} landed on each other, which is a \
             PEB whose first bytes are the tail of a TEB",
            moved.teb().base,
            moved.teb().end(),
            moved.peb().base,
            moved.peb().end()
        );
        assert!(
            moved.teb().base > layout.teb().base && moved.peb().base > layout.peb().base,
            "neither band moved, so this case measured nothing"
        );
    }

    /// The ceiling, which is the reason the chooser refuses rather than
    /// wrapping: a 32-bit guest handed a band above its own address space gets
    /// a truncated pointer, not a wrong one.
    ///
    /// The image here covers everything from the conventional image base to
    /// `SharedUserData`, so there is nowhere legal left. No real image does
    /// this; the point is that the answer is an error naming the span rather
    /// than a placement the guest cannot name.
    #[test]
    fn an_image_that_leaves_no_room_is_refused_naming_the_span_and_the_ceiling() {
        let layout = AddressSpaceLayout::for_architecture(ProcessArchitecture::X86).unwrap();
        let base = TYPICAL_IMAGE_BASE_32 + remu64::DEFAULT_PAGE_SIZE;
        let error = layout
            .with_synthetic_bands_clear_of(base, SHARED_USER_DATA_32 - base)
            .expect_err("an image covering the whole high half leaves no band a legal placement")
            .to_string();
        assert!(
            error.contains("no room"),
            "the refusal must say there is no room rather than report some other symptom of it, \
             but said: {error}"
        );
        assert!(
            error.contains(&format!("{SHARED_USER_DATA_32:#x}")),
            "and must name the ceiling that bounded the search, but said: {error}"
        );
        assert!(
            error.contains(&format!("{base:#x}")),
            "and must name the image span that filled it, but said: {error}"
        );
    }

    /// The chooser is not allowed to answer with something
    /// [`AddressSpaceLayout::validate`] would refuse, so it is asserted over
    /// both widths and over a sweep of image spans rather than over the one
    /// span that motivated it.
    ///
    /// A layout only exists if it validated, so simply *getting* one back is
    /// the assertion; the loop is here so that a search that happens to work
    /// for the SysWOW64 case cannot pass while being wrong one page either
    /// side of it.
    #[test]
    fn every_rescued_layout_is_a_validated_layout() {
        let layout = AddressSpaceLayout::for_architecture(ProcessArchitecture::X86).unwrap();
        let page = remu64::DEFAULT_PAGE_SIZE;
        let mut moved_at_least_once = 0;
        let mut base = layout.heap().base;
        while base < layout.trampolines().end() {
            for size in [page, 0x2_0000, 0x20_0000] {
                let Ok(moved) = layout.with_synthetic_bands_clear_of(base, size) else {
                    continue;
                };
                assert!(
                    moved.teb().base >= base + size || moved.teb().end() <= base,
                    "an image at {base:#x} for {size:#x} bytes left the TEB inside it at {:#x}",
                    moved.teb().base
                );
                assert!(
                    moved.peb().base >= base + size || moved.peb().end() <= base,
                    "an image at {base:#x} for {size:#x} bytes left the PEB inside it at {:#x}",
                    moved.peb().base
                );
                if moved != layout {
                    moved_at_least_once += 1;
                }
            }
            base += page;
        }
        assert!(
            moved_at_least_once > 100,
            "only {moved_at_least_once} of the swept spans moved a band, so this case is close \
             to vacuous"
        );
    }

    /// Wave 6 task BAND: the band the stack prefers is outside the range
    /// Windows loads 64-bit images into, and above the floor the search stops
    /// at — so the common case, a process with nothing mapped there, keeps the
    /// same `stack_base` on every boot.
    #[test]
    fn the_preferred_64_bit_stack_is_outside_the_windows_image_range() {
        let stack = AddressSpaceLayout::for_architecture(ProcessArchitecture::X64)
            .unwrap()
            .stack();
        let (images, images_end) = WINDOWS_IMAGE_RANGE_64;
        assert!(
            stack.end() <= images || stack.base >= images_end,
            "the preferred stack {:#x}..{:#x} is inside the image range {images:#x}..{images_end:#x}",
            stack.base,
            stack.end()
        );
        assert!(stack.base >= STACK_FLOOR_64);
    }

    /// Nothing mapped under the band: the layout comes back as it was, which
    /// is what makes the placement safe to run for every `VMContext`.
    #[test]
    fn a_stack_nothing_is_mapped_under_stays_where_it_was() {
        for layout in layouts() {
            let placed = layout.with_stack_clear_of(&[], |_| false).unwrap();
            assert_eq!(placed, layout, "{:?}", layout.architecture());
        }
    }

    /// A mapped page in the band puts the top under it, and a band the search
    /// then lands on is stepped over rather than overlapped: in a 32-bit layout
    /// the `VirtualAlloc` band sits directly below the stack, so a stack moved
    /// one page down would overlap it, and the answer is the gap under it —
    /// [`PLACEMENT_GUARD`] short of it since H10 fix round 1.
    #[test]
    fn a_stack_over_a_mapped_page_moves_under_it_and_over_every_other_band() {
        let layout = AddressSpaceLayout::for_architecture(ProcessArchitecture::X86).unwrap();
        let mapped = layout.stack().end() - remu64::DEFAULT_PAGE_SIZE;
        let placed = layout
            .with_stack_clear_of(&[], |address| address == mapped)
            .unwrap();
        assert_eq!(
            placed.stack().end(),
            layout.virtual_alloc().base - PLACEMENT_GUARD,
            "the stack must land one guard under the VirtualAlloc band it would otherwise overlap"
        );
        assert_eq!(placed.stack().size, layout.stack().size);
        for band in placed.bands() {
            if band == placed.stack() {
                continue;
            }
            assert!(
                placed.stack().end() <= band.base || band.end() <= placed.stack().base,
                "the moved stack overlaps the {} band",
                band.name
            );
        }

        // 64-bit: a mapped run across the top of the band, and the stack sits
        // directly under the run's lowest page.
        let layout = AddressSpaceLayout::for_architecture(ProcessArchitecture::X64).unwrap();
        let run = (
            layout.stack().base + 0x10_0000,
            layout.stack().end() + 0x10_0000,
        );
        let placed = layout
            .with_stack_clear_of(&[], |address| run.0 <= address && address < run.1)
            .unwrap();
        assert_eq!(placed.stack().end(), run.0);
    }

    /// Every page is asked about at most once, so the cost of a placement is
    /// the distance it moves and not that distance times the band's size.
    #[test]
    fn the_stack_search_asks_about_each_page_at_most_once() {
        let layout = AddressSpaceLayout::for_architecture(ProcessArchitecture::X64).unwrap();
        let page = remu64::DEFAULT_PAGE_SIZE;
        // Every fourth page of the band's top half is mapped.
        let (low, top) = (
            layout.stack().base + layout.stack().size / 2,
            layout.stack().end(),
        );
        let asked = std::cell::RefCell::new(std::collections::HashSet::new());
        let placed = layout
            .with_stack_clear_of(&[], |address| {
                assert!(
                    asked.borrow_mut().insert(address),
                    "page {address:#x} was asked about twice"
                );
                (low..top).contains(&address) && (address / page).is_multiple_of(4)
            })
            .unwrap();
        assert!(placed.stack().end() <= low);
        assert!(asked.borrow().len() as u64 <= (top - placed.stack().base) / page);
    }

    /// Fix round 1: occupied ranges are byte-exact. One that starts and ends
    /// inside a page puts the top at that page's start, and no page is asked
    /// about until the ranges leave a candidate.
    #[test]
    fn a_range_inside_one_page_puts_the_stack_under_that_page() {
        let layout = AddressSpaceLayout::for_architecture(ProcessArchitecture::X64).unwrap();
        let page = layout.stack().base + layout.stack().size / 2;
        let placed = layout
            .with_stack_clear_of(&[(page + 0x800, page + 0xC00)], |_| false)
            .unwrap();
        assert_eq!(placed.stack().end(), page);
    }

    /// A range that starts low and reaches high, with a short one that starts
    /// after it and ends below the candidate: the last range to start below the
    /// top does not overlap, and the one that does is found anyway — the search
    /// asks whether *anything* starting below the top reaches into the
    /// candidate, not only the last range to start.
    #[test]
    fn a_long_range_under_a_short_one_is_not_missed() {
        let layout = AddressSpaceLayout::for_architecture(ProcessArchitecture::X64).unwrap();
        let (base, top) = (layout.stack().base, layout.stack().end());
        let long = (base - 0x4000_0000, top - 0x10_0000);
        // Starts after `long` and ends below the candidate's bottom: the last
        // range to start below the top is clear of the candidate, and only
        // `long`, which starts earlier, reaches into it.
        let short = (base - 0x100_0000, base - 0xFF_F000);
        let asked = std::cell::Cell::new(0u64);
        let placed = layout
            .with_stack_clear_of(&[short, long], |_| {
                asked.set(asked.get() + 1);
                false
            })
            .unwrap();
        assert_eq!(placed.stack().end(), long.0);
        assert_eq!(
            asked.get(),
            layout.stack().size / remu64::DEFAULT_PAGE_SIZE,
            "only the final candidate's pages are asked about"
        );
    }

    /// `with_stack` refuses what `MemoryTrait::map` would assert on.
    #[test]
    fn a_stack_that_is_not_whole_pages_is_refused_when_it_is_sized() {
        let layout = AddressSpaceLayout::for_architecture(ProcessArchitecture::X64).unwrap();
        assert!(layout.with_stack(0x7000_0000_0000, 0x10_0000).is_ok());
        assert!(layout.with_stack(0x7000_0000_0800, 0x10_0000).is_err());
        assert!(layout.with_stack(0x7000_0000_0000, 0x10_0800).is_err());
        assert!(layout.with_stack(0x7000_0000_0000, 0).is_err());
    }

    // -----------------------------------------------------------------------
    // H10: the heap and the trampolines are placed by the stack's search.
    // -----------------------------------------------------------------------

    /// Nothing in the way: both bands come back where they were, at both
    /// widths, so placing them is safe to run for every `VMContext`.
    #[test]
    fn a_heap_and_trampolines_nothing_is_in_stay_where_they_were() {
        for layout in layouts() {
            let placed = layout
                .with_heap_clear_of(&[], |_| false)
                .and_then(|placed| placed.with_trampolines_clear_of(&[], |_| false))
                .unwrap();
            assert_eq!(placed, layout, "{:?}", layout.architecture());
        }
    }

    /// One mapped page at the base, known only to `is_mapped` (the account of
    /// ranges is empty): the 64-bit heap steps under the `VirtualAlloc` band
    /// below it, one [`PLACEMENT_GUARD`] short of it, rather than overlapping
    /// it; the 32-bit heap, which
    /// has no band below it, lands directly under the page. This is the test
    /// that goes red if the last candidate is not asked about.
    #[test]
    fn a_heap_over_a_mapped_page_moves_under_it_and_over_every_other_band() {
        let layout = AddressSpaceLayout::for_architecture(ProcessArchitecture::X64).unwrap();
        let taken = layout.heap().base;
        let placed = layout
            .with_heap_clear_of(&[], |address| address == taken)
            .unwrap();
        assert_eq!(
            placed.heap().end(),
            layout.virtual_alloc().base - PLACEMENT_GUARD
        );
        assert_eq!(placed.heap().size, layout.heap().size);

        let layout = AddressSpaceLayout::for_architecture(ProcessArchitecture::X86).unwrap();
        let taken = layout.heap().base;
        let placed = layout
            .with_heap_clear_of(&[], |address| address == taken)
            .unwrap();
        assert_eq!(placed.heap().end(), taken);
    }

    /// The trampolines, the same way: a 32-bit region whose base page is
    /// taken lands under it, above the PEB band below.
    #[test]
    fn trampolines_over_a_mapped_page_move_under_it() {
        for layout in layouts() {
            let taken = layout.trampolines().base;
            let placed = layout
                .with_trampolines_clear_of(&[], |address| address == taken)
                .unwrap();
            assert_eq!(
                placed.trampolines().end(),
                taken,
                "{:?}",
                layout.architecture()
            );
            assert_eq!(placed.trampolines().size, layout.trampolines().size);
        }
    }

    /// A captured range that starts and ends inside one page of the heap's
    /// band puts the heap under that page, byte-exact, the way it does the
    /// stack.
    #[test]
    fn a_range_inside_one_page_puts_the_heap_under_that_page() {
        let layout = AddressSpaceLayout::for_architecture(ProcessArchitecture::X86).unwrap();
        let page = layout.heap().base + layout.heap().size / 2;
        let placed = layout
            .with_heap_clear_of(&[(page + 0x800, page + 0xC00)], |_| false)
            .unwrap();
        assert_eq!(placed.heap().end(), page);
    }

    /// A 32-bit heap covered from its base upward over every band above it
    /// is placed below that memory — never in the TEB, PEB or trampoline band
    /// the old one-MiB retry would have walked into.
    #[test]
    fn a_32_bit_heap_placed_off_its_base_lands_in_no_other_band() {
        let layout = AddressSpaceLayout::for_architecture(ProcessArchitecture::X86).unwrap();
        for covered_mib in [1u64, 2, 3, 4, 17, 65] {
            let covered = (
                layout.heap().base,
                layout.heap().base + covered_mib * 0x10_0000,
            );
            let placed = layout.with_heap_clear_of(&[covered], |_| false).unwrap();
            assert_eq!(placed.heap().end(), covered.0, "{covered_mib} MiB");
            for band in placed.bands() {
                if band == placed.heap() {
                    continue;
                }
                assert!(
                    placed.heap().end() <= band.base || band.end() <= placed.heap().base,
                    "{covered_mib} MiB: the heap landed in the {} band",
                    band.name
                );
            }
        }
    }

    /// A heap that is not whole pages is searched for as the pages it
    /// touches: the result is page-aligned, which `validate` requires, and
    /// the page its tail sits in is clear too.
    #[test]
    fn a_heap_that_is_not_whole_pages_is_placed_as_the_pages_it_touches() {
        let layout = AddressSpaceLayout::for_architecture(ProcessArchitecture::X64)
            .unwrap()
            .with_heap_region(DEFAULT_HEAP_BASE, 0x1800)
            .unwrap();
        let tail_page = DEFAULT_HEAP_BASE + 0x1000;
        let placed = layout
            .with_heap_clear_of(&[(tail_page + 0xF00, tail_page + 0xF01)], |_| false)
            .unwrap();
        assert_eq!(placed.heap().size, 0x1800);
        // Two whole pages one guard under the `VirtualAlloc` band: searched as
        // 0x1800 bytes the base would be 0x800 short of a page.
        assert_eq!(
            placed.heap().base,
            layout.virtual_alloc().base - PLACEMENT_GUARD - 0x2000
        );
    }

    /// H10 fix round 1, M1: a displaced 64-bit heap does not end flush
    /// against the `VirtualAlloc` band, whose base is the first address
    /// `VirtualAlloc(NULL, …)` hands out. The page directly under that base
    /// and every page up to [`PLACEMENT_GUARD`] below it stay unmapped, so a
    /// write off the heap's end faults instead of landing in a live block;
    /// and a slot that would be free only without the guard is not taken.
    #[test]
    fn a_displaced_64_bit_heap_keeps_a_guard_under_the_virtual_alloc_band() {
        let layout = AddressSpaceLayout::for_architecture(ProcessArchitecture::X64).unwrap();
        let virtual_alloc = layout.virtual_alloc().base;
        let placed = layout
            .with_heap_clear_of(&[(layout.heap().base, layout.heap().base + 1)], |_| false)
            .unwrap();
        let heap = placed.heap();
        assert!(
            heap.end() + PLACEMENT_GUARD <= virtual_alloc,
            "the heap {:#x}..{:#x} ends less than {PLACEMENT_GUARD:#x} under the VirtualAlloc band at {virtual_alloc:#x}",
            heap.base,
            heap.end()
        );
        assert_eq!(heap.end(), virtual_alloc - PLACEMENT_GUARD);

        // The guard is not only where the search happens to stop: with
        // memory mapped so that the only free heap-sized slot near the top is
        // flush against the band, the heap goes under that memory instead.
        let flush = (virtual_alloc - heap.size, virtual_alloc);
        let blocker = (virtual_alloc - 0x30_0000, flush.0);
        let placed = layout
            .with_heap_clear_of(
                &[(layout.heap().base, layout.heap().base + 1), blocker],
                |_| false,
            )
            .unwrap();
        assert_eq!(placed.heap().end(), blocker.0);
    }

    /// No room is an error naming the band and the floor, for the heap and
    /// the trampolines as for the stack.
    #[test]
    fn a_process_that_leaves_the_heap_or_trampolines_no_room_is_refused_naming_the_floor() {
        let layout = AddressSpaceLayout::for_architecture(ProcessArchitecture::X86).unwrap();
        let floor = format!("{:#x}", TYPICAL_IMAGE_BASE_32 + remu64::DEFAULT_PAGE_SIZE);
        for (error, name) in [
            (layout.with_heap_clear_of(&[], |_| true).map(|_| ()), "heap"),
            (
                layout.with_trampolines_clear_of(&[], |_| true).map(|_| ()),
                "import trampolines",
            ),
        ] {
            let error = error.expect_err("nothing is free").to_string();
            assert!(error.contains("no room"), "said: {error}");
            assert!(error.contains(name), "said: {error}");
            assert!(error.contains(&floor), "said: {error}");
        }
    }

    /// A process that leaves no room is refused, naming the band and the
    /// floor, and not answered with a stack over somebody's memory.
    #[test]
    fn a_process_that_leaves_the_stack_no_room_is_refused_naming_the_floor() {
        let layout = AddressSpaceLayout::for_architecture(ProcessArchitecture::X86).unwrap();
        let error = layout
            .with_stack_clear_of(&[], |_| true)
            .expect_err("nothing is free, so there is nowhere to put the stack")
            .to_string();
        let floor = TYPICAL_IMAGE_BASE_32 + remu64::DEFAULT_PAGE_SIZE;
        assert!(error.contains("no room"), "said: {error}");
        assert!(error.contains("stack"), "said: {error}");
        assert!(error.contains(&format!("{floor:#x}")), "said: {error}");
    }

    /// ARM64 is a `ProcessArchitecture` a dump can report. It is not one this
    /// crate can lay out memory for, and saying so here is cheaper than a guest
    /// that faults on its first instruction.
    #[test]
    fn there_is_no_layout_for_an_architecture_this_emulator_cannot_execute() {
        let error = AddressSpaceLayout::for_architecture(ProcessArchitecture::Arm64)
            .expect_err("rdex does not emulate ARM64");
        assert!(
            error.to_string().to_lowercase().contains("arm64"),
            "the refusal must name the architecture, but said: {error}"
        );
    }
}
