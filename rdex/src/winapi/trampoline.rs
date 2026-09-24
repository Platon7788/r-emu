//! The synthetic page that emulated imports live on.
//!
//! # Why a page of `INT3` and not a hook on an address
//!
//! An emulated import has to be a real address, because the guest does real
//! things with it: stores it in an import thunk, hands it to `GetProcAddress`,
//! compares it against null, `call`s it through a register. So we reserve a
//! region of guest address space, give each registered API a 16-byte slot in
//! it, and make the slot *trap* when executed.
//!
//! The region is sized by the caller and defaults to
//! [`DEFAULT_TRAMPOLINE_SLOTS`], whose doc comment carries the measurement that
//! chose the number.
//!
//! The trap byte is `0xCC` — `INT3` — and the choice is forced by remu64's hook
//! contract rather than by taste:
//!
//! - A RIP write from `on_pre_code`, `on_fetch`, `on_code`, or a fetch-time
//!   `on_mem_fault` is **silently discarded**: `step` snapshots RIP before those
//!   hooks and rewrites it from the snapshot once the instruction is decoded. A
//!   trampoline serviced from any of them could not return to its caller.
//! - `on_interrupt` runs *during* execution, after `step` has already advanced
//!   RIP past the instruction, and `INT3` is not a control transfer — so a RIP
//!   write from it survives. That is exactly the "and now `ret`" the trampoline
//!   needs.
//! - `INT3` is also the only trap that leaves the argument registers alone.
//!   `SYSCALL` overwrites RCX with the return address before any hook runs,
//!   which would destroy the emulated import's *first* Win64 argument.
//! - It is one byte, so a slot is unambiguous: the interrupt hook computes the
//!   slot address as `RIP - size` and gets the byte it executed.
//!
//! # Divergence from Windows
//!
//! On Windows an import resolves to real code inside a real DLL. Here it
//! resolves into a page that contains no code at all. Nothing that reads the
//! bytes at an import address — a hook checker, an anti-tamper CRC over
//! `kernel32` — will see what it expects. That is an accepted cost: the point of
//! this layer is to make a dumped function that calls `HeapAlloc` produce the
//! right answer, not to reproduce the loader's output.

use std::collections::HashMap;

use remu64::memory::MemoryTrait;
use remu64::{EmulatorError, Permission, Result};

use crate::syscall::GuestEngine;
use crate::winapi::ShimAbi;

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
/// replaces was not subtle: [`Trampolines::reserve`] refuses, so *loading* a
/// program with 300 imports failed outright.
///
/// 4096 slots is 64 KiB of guest address space — sixteen pages of `INT3`,
/// which costs nothing next to the images being emulated.
pub const DEFAULT_TRAMPOLINE_SLOTS: usize = 4096;

/// Size of the region [`DEFAULT_TRAMPOLINE_SLOTS`] slots need.
pub const DEFAULT_TRAMPOLINE_REGION_SIZE: usize =
    DEFAULT_TRAMPOLINE_SLOTS * TRAMPOLINE_STRIDE as usize;

/// Where the trampoline page goes if the caller does not choose.
///
/// It sits above the heap region and looks like a user-mode address, so guest
/// code that sanity-checks a function pointer is satisfied. It is inside the
/// range Windows loads 64-bit DLLs into, and a real dump may already own it,
/// which is why `VMContext::new` and `WindowsEnvironment::from_process` place
/// the region against the process's memory
/// ([`AddressSpaceLayout::with_trampolines_placed`](crate::AddressSpaceLayout::with_trampolines_placed),
/// H10) before anything installs it. [`Trampolines::install`] still probes
/// upwards, as a net under that placement.
pub const DEFAULT_TRAMPOLINE_BASE: u64 = 0x0000_7FFE_0000_0000;

/// How many page-sized steps [`Trampolines::install`] will take looking for
/// free address space before giving up.
const INSTALL_PROBE_ATTEMPTS: u64 = 256;

/// The `INT3` opcode. See the module docs for why this and nothing else.
const TRAP_OPCODE: u8 = 0xCC;

/// One slot: the API that owns it, and what its callee's stack discipline is.
///
/// The ABI is `Option` because a slot can exist without an implementation —
/// that is [`Trampolines::declare`](Trampolines), the import a guest may
/// resolve but may not call. Calling one fails naming the API before any stack
/// arithmetic happens, so there is no pop to get right and nothing to invent.
struct Slot {
    name: String,
    /// How many bytes this API's callee pops in a 32-bit guest, or `None` for
    /// a declared-but-unimplemented import. See [`ShimAbi`].
    abi: Option<ShimAbi>,
}

/// The reserved page and the name that owns each slot in it.
pub struct Trampolines {
    base: u64,
    /// Bytes of address space the region occupies. A whole number of pages,
    /// because [`MemoryTrait::map`] asserts that rather than returning an
    /// error.
    region_size: usize,
    installed: bool,
    /// Slot index to what is registered there, in registration order.
    slots: Vec<Slot>,
    /// Upper-cased name to slot index. Windows exports are case-sensitive, but
    /// the names reaching us come from a mix of guest strings and Rust string
    /// literals, and a case mismatch between the two is a debugging tarpit
    /// rather than a finding — so lookup is deliberately case-insensitive.
    by_name: HashMap<String, usize>,
}

impl Trampolines {
    /// A table that has not been installed yet, with room for
    /// [`DEFAULT_TRAMPOLINE_SLOTS`] imports. No address is valid until
    /// [`install`](Self::install) has fixed the base.
    pub fn new(base: u64) -> Self {
        Self::with_slots(base, DEFAULT_TRAMPOLINE_SLOTS)
    }

    /// A table sized for at least `slots` imports.
    ///
    /// The region is rounded **up** to a whole page, so the capacity this
    /// reports can exceed `slots`; [`capacity`](Self::capacity) is the number
    /// that is true. `slots == 0` is rounded up to one page as well rather than
    /// producing a zero-sized mapping, which [`MemoryTrait::map`] asserts on —
    /// a table with no slots is useless but it is not a crash.
    pub fn with_slots(base: u64, slots: usize) -> Self {
        let bytes = slots.saturating_mul(TRAMPOLINE_STRIDE as usize);
        let page = remu64::DEFAULT_PAGE_SIZE as usize;
        let region_size = bytes.next_multiple_of(page).max(page);
        Self {
            base,
            region_size,
            installed: false,
            slots: Vec::new(),
            by_name: HashMap::new(),
        }
    }

    /// Map the trampoline page into `engine` and fill it with traps.
    ///
    /// The requested base is tried first; if something is already mapped there
    /// the search steps up a page at a time. A dump's address space is not ours
    /// to choose, and failing the whole environment because one arbitrary
    /// address was taken would be worse than moving.
    ///
    /// The page is mapped `READ | EXEC` and never `WRITE`: the guest has no
    /// business writing to it, and a write that faults is a far better finding
    /// than one that silently rewrites an import. The trap bytes go in through
    /// [`MemoryTrait::write_code`], which is the documented way to place code on
    /// a page that is not writable.
    pub fn install(&mut self, engine: &mut GuestEngine) -> Result<()> {
        if self.installed {
            return Ok(());
        }

        let mut candidate = self.base;
        for _ in 0..INSTALL_PROBE_ATTEMPTS {
            if engine
                .memory
                .map(
                    candidate,
                    self.region_size,
                    Permission::READ | Permission::EXEC,
                )
                .is_ok()
            {
                engine
                    .memory
                    .write_code(candidate, &vec![TRAP_OPCODE; self.region_size])?;
                self.base = candidate;
                self.installed = true;
                return Ok(());
            }
            candidate += self.region_size as u64;
        }

        Err(EmulatorError::HookError(format!(
            "could not reserve an API trampoline region of {:#x} bytes: every candidate from \
             {:#x} to {:#x} is already mapped. Choose an unused range with \
             WindowsEnvironment::with_trampoline_base.",
            self.region_size,
            self.base,
            candidate - self.region_size as u64
        )))
    }

    /// Whether the page has been mapped and the base is final.
    pub fn is_installed(&self) -> bool {
        self.installed
    }

    /// First address of the reserved region.
    pub fn base(&self) -> u64 {
        self.base
    }

    /// One past the last address of the reserved region.
    pub fn end(&self) -> u64 {
        self.base + self.region_size as u64
    }

    /// Bytes of guest address space the region occupies.
    pub fn region_size(&self) -> usize {
        self.region_size
    }

    /// How many emulated imports this table can hold. Derived from the region
    /// size, never assumed, so a caller filling the table cannot pin a number
    /// that the region size has moved out from under.
    pub fn capacity(&self) -> usize {
        self.region_size / TRAMPOLINE_STRIDE as usize
    }

    /// How many slots are taken.
    pub fn len(&self) -> usize {
        self.slots.len()
    }

    /// Whether no import has been registered yet.
    pub fn is_empty(&self) -> bool {
        self.slots.is_empty()
    }

    /// Whether `address` falls in the reserved region at all — slot-aligned or
    /// not, registered or not.
    pub fn contains(&self, address: u64) -> bool {
        self.installed && address >= self.base && address < self.end()
    }

    /// Give `name` a slot if it does not have one, and return its address.
    ///
    /// Idempotent: asking twice for the same name returns the same address, so
    /// a guest that resolves an import repeatedly sees a stable pointer, as it
    /// would on Windows.
    ///
    /// `abi` is what the *callee* does to the stack — `None` for a declared
    /// import with no implementation. A second reservation of the same name
    /// **upgrades** `None` to a known ABI but never overwrites a known one with
    /// `None`, so declaring an import and then registering a handler for it
    /// leaves the slot knowing how much to pop, and the reverse order does not
    /// forget.
    pub fn reserve(&mut self, name: &str, abi: Option<ShimAbi>) -> Result<u64> {
        if !self.installed {
            return Err(EmulatorError::HookError(format!(
                "cannot reserve a trampoline for `{}` before the trampoline page is installed",
                name
            )));
        }

        let key = name.to_uppercase();
        if let Some(&index) = self.by_name.get(&key) {
            if let Some(abi) = abi {
                self.slots[index].abi = Some(abi);
            }
            return Ok(self.address_of_slot(index));
        }

        let index = self.slots.len();
        if index >= self.capacity() {
            return Err(EmulatorError::HookError(format!(
                "out of API trampoline slots ({} of {}) while registering `{}`. Ask for more with \
                 WindowsEnvironment::with_trampoline_slots.",
                index,
                self.capacity(),
                name
            )));
        }

        self.slots.push(Slot {
            name: name.to_string(),
            abi,
        });
        self.by_name.insert(key, index);
        Ok(self.address_of_slot(index))
    }

    /// The callee stack discipline registered at `address`, if the slot has an
    /// implementation.
    ///
    /// Fails for the same reasons [`name_at`](Self::name_at) does, and the same
    /// way: an address inside the region that is not the start of a registered
    /// slot is a guest that jumped into the middle of an emulated import.
    pub fn abi_at(&self, address: u64) -> Result<Option<ShimAbi>> {
        self.slot_at(address).map(|slot| slot.abi)
    }

    /// The address `name` was given, if it has one.
    pub fn address_of(&self, name: &str) -> Option<u64> {
        self.by_name
            .get(&name.to_uppercase())
            .map(|&index| self.address_of_slot(index))
    }

    /// The name registered at `address`.
    ///
    /// Fails loudly for an address inside the region that is not the start of a
    /// registered slot: reaching one means the guest jumped into the middle of
    /// the trampoline page, and guessing which API it meant would invent a call
    /// that never happened.
    pub fn name_at(&self, address: u64) -> Result<&str> {
        self.slot_at(address).map(|slot| slot.name.as_str())
    }

    /// The slot at `address`, or the refusal [`name_at`](Self::name_at)
    /// documents.
    fn slot_at(&self, address: u64) -> Result<&Slot> {
        let offset = address - self.base;
        if !offset.is_multiple_of(TRAMPOLINE_STRIDE) {
            return Err(EmulatorError::HookError(format!(
                "execution reached {:#x}, inside the API trampoline page, but not at the start of \
                 a slot — the guest jumped into the middle of an emulated import",
                address
            )));
        }

        let index = (offset / TRAMPOLINE_STRIDE) as usize;
        self.slots.get(index).ok_or_else(|| {
            EmulatorError::HookError(format!(
                "call to an unregistered API trampoline at {:#x} (slot {}); no Windows API is \
                 bound to that address",
                address, index
            ))
        })
    }

    /// Every registered name, in registration order.
    pub fn names(&self) -> impl Iterator<Item = &str> {
        self.slots.iter().map(|slot| slot.name.as_str())
    }

    /// Every registered name with the callee stack discipline recorded for it,
    /// in registration order. `None` for a declared-but-unimplemented import.
    pub fn entries(&self) -> impl Iterator<Item = (&str, Option<ShimAbi>)> {
        self.slots.iter().map(|slot| (slot.name.as_str(), slot.abi))
    }

    fn address_of_slot(&self, index: usize) -> u64 {
        self.base + index as u64 * TRAMPOLINE_STRIDE
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: u64 = 0x0000_7FFE_0000_0000;
    const PAGE: usize = remu64::DEFAULT_PAGE_SIZE as usize;

    /// The default is the measured one, and it is a whole number of pages.
    #[test]
    fn the_default_table_holds_the_documented_number_of_imports() {
        let table = Trampolines::new(BASE);
        assert_eq!(table.capacity(), DEFAULT_TRAMPOLINE_SLOTS);
        assert_eq!(table.region_size(), DEFAULT_TRAMPOLINE_REGION_SIZE);
        assert_eq!(table.region_size() % PAGE, 0);
        assert_eq!(table.end() - table.base(), table.region_size() as u64);
    }

    /// The region has to be a whole number of pages because
    /// [`MemoryTrait::map`] *asserts* that rather than returning an error — an
    /// unaligned size would abort the process from inside `install`.
    #[test]
    fn an_odd_slot_count_is_rounded_up_to_a_whole_page() {
        for slots in [0usize, 1, 3, 100, 257, 4097] {
            let table = Trampolines::with_slots(BASE, slots);
            assert_eq!(
                table.region_size() % PAGE,
                0,
                "{slots} slots produced a region of {:#x} bytes, which `map` would assert on",
                table.region_size()
            );
            assert!(
                table.capacity() >= slots.max(1),
                "{slots} slots must not round *down*, but the capacity is {}",
                table.capacity()
            );
        }
    }

    /// 256 was the old capacity and 62 of the 101 sample binaries need more
    /// than that; the point of the parameter is that the new default is bigger.
    #[test]
    fn the_default_is_larger_than_the_single_page_it_replaced() {
        assert!(
            Trampolines::new(BASE).capacity() > PAGE / TRAMPOLINE_STRIDE as usize,
            "the default table must hold more than the one page it used to be"
        );
    }

    /// Reserving before `install` is refused, so no address is handed out that
    /// a later probe could move.
    #[test]
    fn a_reservation_before_install_is_refused_by_name() {
        let error = Trampolines::new(BASE)
            .reserve("HeapAlloc", Some(ShimAbi::stdcall(3)))
            .expect_err("no slot exists before the region is mapped")
            .to_string();
        assert!(
            error.contains("HeapAlloc"),
            "the refusal must name the import, but said: {error}"
        );
    }
}
