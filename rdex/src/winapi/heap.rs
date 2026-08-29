//! A heap for dumped code that allocates.
//!
//! `RtlAllocateHeap` is the single most common thing a dumped function calls
//! that it cannot do for itself, so this is the API layer's centre of gravity.
//!
//! # Divergence from Windows
//!
//! The real NT heap keeps its bookkeeping *in the guest's address space*, in an
//! `_HEAP_ENTRY` immediately below every block. This one keeps it on the host
//! side, in [`HeapAllocator`], and hands the guest nothing but the payload. Two
//! reasons:
//!
//! 1. A guest that overruns a block corrupts only its neighbour's data, not the
//!    allocator's idea of the world, so a bug in the code under analysis stays a
//!    bug in the code under analysis instead of becoming an emulator crash.
//! 2. The `_HEAP_ENTRY` layout is version-specific and undocumented. Inventing
//!    one would be a fiction that malware which walks the heap could catch us
//!    out on anyway.
//!
//! Code that reads its own block header will therefore see the previous block's
//! tail or a zero page rather than a plausible header. That is the accepted
//! cost, and it fails visibly rather than quietly.

use std::collections::HashMap;

use remu64::memory::MemoryTrait;
use remu64::{EmulatorError, Permission, Result};

use crate::syscall::GuestEngine;

/// Where the heap region goes if the caller does not choose. Clear of the
/// trampoline page and of the stack [`FunctionExecutor`](crate::FunctionExecutor)
/// maps for itself.
pub const DEFAULT_HEAP_BASE: u64 = 0x0000_7FFC_0000_0000;

/// How much address space the heap gets by default: 1 MiB, which is far more
/// than a single dumped function realistically asks for and small enough that
/// mapping it costs nothing.
pub const DEFAULT_HEAP_SIZE: u64 = 0x0010_0000;

/// Granularity of every allocation. The NT heap's is 16 on x64 and a good deal
/// of hand-written SSE code assumes it.
const HEAP_GRANULARITY: u64 = 16;

/// Smallest remainder worth splitting a reused free block for. Below this the
/// whole block is handed over, which wastes at most 31 bytes and keeps the free
/// list from filling with unusable slivers.
const MIN_SPLIT_REMAINDER: u64 = 32;

/// `HEAP_ZERO_MEMORY` — the only `RtlAllocateHeap` flag this allocator honours.
pub const HEAP_ZERO_MEMORY: u64 = 0x0000_0008;

/// How many page-sized steps [`HeapAllocator::install`] will take looking for
/// free address space before giving up.
const INSTALL_PROBE_ATTEMPTS: u64 = 64;

/// A bump allocator with a first-fit free list over one mapped region.
///
/// The handle the guest gets back from `GetProcessHeap` is the region's base
/// address, so a `HeapAlloc` whose `hHeap` came from somewhere else is caught
/// rather than silently serviced.
pub struct HeapAllocator {
    base: u64,
    size: u64,
    /// Next never-yet-allocated address. Everything below it has been handed
    /// out at least once.
    brk: u64,
    installed: bool,
    /// Payload address to payload size, for every block the guest currently
    /// owns.
    live: HashMap<u64, u64>,
    /// Returned blocks available for reuse, as `(address, size)`.
    free: Vec<(u64, u64)>,
}

impl HeapAllocator {
    /// An allocator over `[base, base + size)`. Nothing is mapped until
    /// [`install`](Self::install).
    pub fn new(base: u64, size: u64) -> Self {
        Self {
            base,
            size,
            brk: base,
            installed: false,
            live: HashMap::new(),
            free: Vec::new(),
        }
    }

    /// Map the heap region read/write.
    ///
    /// Like the trampoline page, the requested base is only a request: a dump
    /// may already own it, and moving is better than refusing to run.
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
                    self.size as usize,
                    Permission::READ | Permission::WRITE,
                )
                .is_ok()
            {
                self.base = candidate;
                self.brk = candidate;
                self.installed = true;
                return Ok(());
            }
            candidate += self.size;
        }

        Err(EmulatorError::HookError(format!(
            "could not reserve a {:#x}-byte heap region: every candidate from {:#x} to {:#x} is \
             already mapped. Choose an unused range with WindowsEnvironment::with_heap_region.",
            self.size,
            self.base,
            candidate - self.size
        )))
    }

    /// The value `GetProcessHeap` hands back, and the `hHeap` every
    /// `HeapAlloc`/`HeapFree` must present.
    pub fn handle(&self) -> u64 {
        self.base
    }

    /// Whether `handle` is this heap's. A null handle is *not* accepted: the
    /// usual way a guest ends up with one is a `GetProcessHeap` whose result was
    /// never checked, and servicing it would hide that.
    pub fn owns_handle(&self, handle: u64) -> bool {
        self.installed && handle == self.base
    }

    /// Whether `address` is the start of a block the guest currently owns.
    pub fn is_live(&self, address: u64) -> bool {
        self.live.contains_key(&address)
    }

    /// Size of the block starting at `address`, if the guest owns one there.
    pub fn block_size(&self, address: u64) -> Option<u64> {
        self.live.get(&address).copied()
    }

    /// Hand out `bytes` of zero-or-more bytes, or `None` if the region is
    /// exhausted.
    ///
    /// A zero-byte request gets a real, distinct, non-null address, which is
    /// what `RtlAllocateHeap` does — returning null there would look like
    /// failure.
    ///
    /// The returned block's contents are whatever the last owner left, exactly
    /// as on Windows; pass `zero` to get `HEAP_ZERO_MEMORY` behaviour.
    pub fn allocate(
        &mut self,
        engine: &mut GuestEngine,
        bytes: u64,
        zero: bool,
    ) -> Result<Option<u64>> {
        if !self.installed {
            return Ok(None);
        }

        let want = bytes.max(1).next_multiple_of(HEAP_GRANULARITY);

        let (address, block) = match self.take_free_block(want) {
            Some(reused) => reused,
            None => {
                // Bump. `checked_add` rather than a bare `+` because `want`
                // comes from the guest and a 2^64-ish request must fail, not
                // wrap into a valid-looking address.
                match self.brk.checked_add(want) {
                    Some(end) if end <= self.base + self.size => {
                        let address = self.brk;
                        self.brk = end;
                        (address, want)
                    }
                    _ => return Ok(None),
                }
            }
        };

        self.live.insert(address, block);

        if zero {
            engine.memory.write(address, &vec![0u8; block as usize])?;
        }

        Ok(Some(address))
    }

    /// Return a block. `false` means the guest freed something this heap never
    /// handed out, or freed it twice — a real bug in the code under analysis,
    /// and the caller should surface it rather than shrug.
    pub fn free(&mut self, address: u64) -> bool {
        match self.live.remove(&address) {
            Some(size) => {
                self.free.push((address, size));
                true
            }
            None => false,
        }
    }

    /// First-fit over the free list, splitting a block that is comfortably
    /// larger than the request.
    ///
    /// Returns the address and the size actually committed to it, which is the
    /// request when the block was split and the whole block when the remainder
    /// was too small to be worth tracking. Recording the committed size rather
    /// than the request is what stops the leftover bytes from leaking on the
    /// next free.
    fn take_free_block(&mut self, want: u64) -> Option<(u64, u64)> {
        let index = self.free.iter().position(|&(_, size)| size >= want)?;
        let (address, size) = self.free.swap_remove(index);

        let remainder = size - want;
        if remainder >= MIN_SPLIT_REMAINDER {
            self.free.push((address + want, remainder));
            Some((address, want))
        } else {
            Some((address, size))
        }
    }
}

impl Default for HeapAllocator {
    fn default() -> Self {
        Self::new(DEFAULT_HEAP_BASE, DEFAULT_HEAP_SIZE)
    }
}
