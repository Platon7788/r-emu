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

use crate::process_trait::ProcessArchitecture;
use anyhow::{Result, bail};

use crate::winapi::{
    DEFAULT_HEAP_BASE, DEFAULT_HEAP_SIZE, DEFAULT_TRAMPOLINE_BASE, DEFAULT_TRAMPOLINE_SLOTS,
    DEFAULT_VIRTUAL_BASE, TRAMPOLINE_STRIDE,
};

/// `SharedUserData` on 32-bit Windows: kernel-mapped, and the ceiling of a
/// 32-bit user address space. Nothing this crate synthesises may reach it.
pub const SHARED_USER_DATA_32: u64 = 0x7FFE_0000;

/// The conventional `.exe` image base on 32-bit Windows. Nothing this crate
/// synthesises may sit at or below it, because that is where the image under
/// analysis goes.
pub const TYPICAL_IMAGE_BASE_32: u64 = 0x0040_0000;

/// Top of the low canonical half on x86-64 — the highest address a user-mode
/// pointer can hold on the hardware this emulator models.
pub const MAX_USER_ADDRESS_64: u64 = 0x0000_7FFF_FFFF_FFFF;

/// Where a call made by this crate returns to in a 64-bit guest: the
/// non-canonical address `FunctionExecutor` has used since before this layout
/// existed. See [`AddressSpaceLayout::return_sentinel`].
pub const RETURN_SENTINEL_64: u64 = 0xFFFF_8000_0000_0000;

/// The same sentinel for a 32-bit guest: the last page a 32-bit pointer can
/// name, well above [`SHARED_USER_DATA_32`] and so above every band.
pub const RETURN_SENTINEL_32: u64 = 0xFFFF_F000;

/// Highest address a 32-bit pointer can hold at all. The 32-bit layout is held
/// to [`SHARED_USER_DATA_32`], which is far stricter; this is the constant the
/// *truncation* argument is actually about, and both are asserted.
pub const MAX_USER_ADDRESS_32: u64 = 0xFFFF_FFFF;

// ---------------------------------------------------------------------------
// The 32-bit band.
//
// Ordered ascending, with a gap between each pair. The gaps are not decoration:
// `HeapAllocator::install` probes up to 64 pages (256 KiB) upward looking for
// free space, and `Trampolines::install` up to 256 pages (1 MiB), when a real
// process image already owns the address they wanted. A band whose successor
// starts immediately after it would be walked into by that probe.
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
// The 64-bit band — the addresses rdex has always used, restated here as one
// layout instead of five constants in five modules. The values are *read from*
// those constants rather than copied, so this is not a second statement of any
// of them.
// ---------------------------------------------------------------------------

/// Lowest address of the 64-bit call stack. `FunctionExecutor` has always
/// reported `0x0000_7FFF_F000_0000` as its `stack_base`, meaning the **top**;
/// this is that minus [`STACK_SIZE_64`].
const STACK_TOP_64: u64 = 0x0000_7FFF_F000_0000;
/// 256 MiB, unchanged from the value `FunctionExecutor::setup_stack` has always
/// passed.
const STACK_SIZE_64: u64 = 0x1000_0000;
/// The synthetic TEB band, whose base is
/// [`DEFAULT_SYNTHETIC_TEB_BASE`](crate::pe_process::DEFAULT_SYNTHETIC_TEB_BASE).
const TEB_SIZE_64: u64 = crate::pe_process::SYNTHETIC_TEB_SIZE;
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
                    base: crate::pe_process::DEFAULT_SYNTHETIC_TEB_BASE,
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
                    size: trampoline_region_size(DEFAULT_TRAMPOLINE_SLOTS),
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
                    size: crate::pe_process::SYNTHETIC_TEB_SIZE,
                },
                peb: Band {
                    name: "synthetic PEB",
                    base: PEB_BASE_32,
                    size: crate::peb::SYNTHETIC_PEB_SIZE,
                },
                trampolines: Band {
                    name: "import trampolines",
                    base: TRAMPOLINE_BASE_32,
                    size: trampoline_region_size(DEFAULT_TRAMPOLINE_SLOTS),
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
    pub fn with_trampoline_slots(mut self, slots: usize) -> Result<Self> {
        self.trampolines.size = trampoline_region_size(slots);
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
    pub fn teb_fields(&self) -> crate::winapi::TebLayout {
        crate::winapi::TebLayout::for_architecture(self.architecture)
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

        let needed = trampoline_region_size(self.trampoline_slots);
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

/// Bytes `slots` trampolines occupy, rounded up to a whole page the way
/// [`Trampolines::with_slots`](crate::winapi::Trampolines::with_slots) rounds.
///
/// Saturating, so a slot count that cannot be expressed in bytes produces a
/// region that [`AddressSpaceLayout::validate`] then refuses by width, rather
/// than a wrapped size that would pass every check.
fn trampoline_region_size(slots: usize) -> u64 {
    let bytes = (slots as u64).saturating_mul(TRAMPOLINE_STRIDE);
    let page = remu64::DEFAULT_PAGE_SIZE;
    bytes.next_multiple_of(page).max(page)
}

#[cfg(test)]
mod tests {
    use super::*;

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
        assert_eq!(layout.stack_top(), 0x0000_7FFF_F000_0000);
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
