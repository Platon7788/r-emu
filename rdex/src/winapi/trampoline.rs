//! The synthetic page that emulated imports live on.
//!
//! # Why a page of `INT3` and not a hook on an address
//!
//! An emulated import has to be a real address, because the guest does real
//! things with it: stores it in an import thunk, hands it to `GetProcAddress`,
//! compares it against null, `call`s it through a register. So we reserve a page
//! of guest address space, give each registered API a 16-byte slot in it, and
//! make the slot *trap* when executed.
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

/// Bytes of address space each emulated import owns.
///
/// Only the first byte is ever executed. The slot is padded out to 16 so that a
/// trampoline address is recognisably aligned and a stray jump into the middle
/// of the page can be rejected rather than silently mapped to the wrong API.
pub const TRAMPOLINE_STRIDE: u64 = 16;

/// Size of the reserved region, and therefore
/// `TRAMPOLINE_REGION_SIZE / TRAMPOLINE_STRIDE` = 256 emulated imports.
pub const TRAMPOLINE_REGION_SIZE: usize = 0x1000;

/// Where the trampoline page goes if the caller does not choose.
///
/// Picked to sit below the stack [`FunctionExecutor`](crate::FunctionExecutor)
/// maps for itself and clear of the heap region, while still looking like a
/// user-mode address so guest code that sanity-checks a function pointer is
/// satisfied. A real dump may already own this range, which is why
/// [`Trampolines::install`] probes upwards rather than insisting.
pub const DEFAULT_TRAMPOLINE_BASE: u64 = 0x0000_7FFE_0000_0000;

/// How many page-sized steps [`Trampolines::install`] will take looking for
/// free address space before giving up.
const INSTALL_PROBE_ATTEMPTS: u64 = 256;

/// The `INT3` opcode. See the module docs for why this and nothing else.
const TRAP_OPCODE: u8 = 0xCC;

/// The reserved page and the name that owns each slot in it.
pub struct Trampolines {
    base: u64,
    installed: bool,
    /// Slot index to the name registered there, in registration order.
    slots: Vec<String>,
    /// Upper-cased name to slot index. Windows exports are case-sensitive, but
    /// the names reaching us come from a mix of guest strings and Rust string
    /// literals, and a case mismatch between the two is a debugging tarpit
    /// rather than a finding — so lookup is deliberately case-insensitive.
    by_name: HashMap<String, usize>,
}

impl Trampolines {
    /// A table that has not been installed yet. No address is valid until
    /// [`install`](Self::install) has fixed the base.
    pub fn new(base: u64) -> Self {
        Self {
            base,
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
                    TRAMPOLINE_REGION_SIZE,
                    Permission::READ | Permission::EXEC,
                )
                .is_ok()
            {
                engine
                    .memory
                    .write_code(candidate, &[TRAP_OPCODE; TRAMPOLINE_REGION_SIZE])?;
                self.base = candidate;
                self.installed = true;
                return Ok(());
            }
            candidate += TRAMPOLINE_REGION_SIZE as u64;
        }

        Err(EmulatorError::HookError(format!(
            "could not reserve an API trampoline page: every candidate from {:#x} to {:#x} is \
             already mapped. Choose an unused range with \
             WindowsEnvironment::with_trampoline_base.",
            self.base,
            candidate - TRAMPOLINE_REGION_SIZE as u64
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
        self.base + TRAMPOLINE_REGION_SIZE as u64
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
    pub fn reserve(&mut self, name: &str) -> Result<u64> {
        if !self.installed {
            return Err(EmulatorError::HookError(format!(
                "cannot reserve a trampoline for `{}` before the trampoline page is installed",
                name
            )));
        }

        let key = name.to_uppercase();
        if let Some(&index) = self.by_name.get(&key) {
            return Ok(self.address_of_slot(index));
        }

        let index = self.slots.len();
        if (index as u64 + 1) * TRAMPOLINE_STRIDE > TRAMPOLINE_REGION_SIZE as u64 {
            return Err(EmulatorError::HookError(format!(
                "out of API trampoline slots ({} of {}) while registering `{}`",
                index,
                TRAMPOLINE_REGION_SIZE as u64 / TRAMPOLINE_STRIDE,
                name
            )));
        }

        self.slots.push(name.to_string());
        self.by_name.insert(key, index);
        Ok(self.address_of_slot(index))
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
        let offset = address - self.base;
        if !offset.is_multiple_of(TRAMPOLINE_STRIDE) {
            return Err(EmulatorError::HookError(format!(
                "execution reached {:#x}, inside the API trampoline page, but not at the start of \
                 a slot — the guest jumped into the middle of an emulated import",
                address
            )));
        }

        let index = (offset / TRAMPOLINE_STRIDE) as usize;
        self.slots.get(index).map(String::as_str).ok_or_else(|| {
            EmulatorError::HookError(format!(
                "call to an unregistered API trampoline at {:#x} (slot {}); no Windows API is \
                 bound to that address",
                address, index
            ))
        })
    }

    /// Every registered name, in registration order.
    pub fn names(&self) -> impl Iterator<Item = &str> {
        self.slots.iter().map(String::as_str)
    }

    fn address_of_slot(&self, index: usize) -> u64 {
        self.base + index as u64 * TRAMPOLINE_STRIDE
    }
}
