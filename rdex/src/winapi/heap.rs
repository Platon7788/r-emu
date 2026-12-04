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

use std::collections::{BTreeMap, BTreeSet, HashMap};

use remu64::memory::MemoryTrait;
use remu64::{EmulatorError, Permission, Result};

use crate::syscall::GuestEngine;

// Defined in `address_space`, below this module (task ARCH-AUDIT-1).
pub use crate::address_space::DEFAULT_HEAP_BASE;

pub use crate::address_space::DEFAULT_HEAP_SIZE;

/// Granularity of every allocation. The NT heap's is 16 on x64 and a good deal
/// of hand-written SSE code assumes it.
const HEAP_GRANULARITY: u64 = 16;

/// Smallest remainder worth splitting a reused free block for. Below this the
/// whole block is handed over, which wastes at most 31 bytes and keeps the free
/// list from filling with unusable slivers.
const MIN_SPLIT_REMAINDER: u64 = 32;

/// `HEAP_ZERO_MEMORY` — the only `RtlAllocateHeap` flag this allocator honours.
pub const HEAP_ZERO_MEMORY: u64 = 0x0000_0008;

/// `HEAP_REALLOC_IN_PLACE_ONLY` — "fail rather than move me".
///
/// A caller that passes it is holding interior pointers into the block and has
/// no way to fix them up, so a reallocation that moved the block would leave
/// every one of them dangling. Honouring the flag by *failing* is therefore not
/// a limitation; it is the whole contract.
pub const HEAP_REALLOC_IN_PLACE_ONLY: u64 = 0x0000_0010;

/// How many page-sized steps [`HeapAllocator::install`] will take looking for
/// free address space before giving up.
const INSTALL_PROBE_ATTEMPTS: u64 = 64;

/// A bump allocator with a first-fit free list over one mapped region.
///
/// The handle the guest gets back from `GetProcessHeap` is the region's base
/// address, so a `HeapAlloc` whose `hHeap` came from somewhere else is caught
/// rather than silently serviced.
///
/// `Clone` (task R21): the function probe restores the heap's bookkeeping
/// before every probe, from a copy taken when its environment was built.
#[derive(Clone)]
pub struct HeapAllocator {
    base: u64,
    size: u64,
    /// Next never-yet-allocated address. Everything below it has been handed
    /// out at least once.
    brk: u64,
    installed: bool,
    /// Payload address to what is known about the block, for every block the
    /// guest currently owns.
    live: HashMap<u64, Block>,
    /// Returned blocks available for reuse, as `(address, size)`, where the
    /// size is the *committed* one — the bytes the block really occupies.
    free: Vec<(u64, u64)>,
    /// The heaps the program made, by handle, and the blocks of each.
    made: BTreeMap<u64, BTreeSet<u64>>,
}

/// What a live block records.
///
/// Two numbers rather than one, and the reason is `HeapSize`. The real NT heap
/// keeps both as well: the block's own extent, and `_HEAP_ENTRY.UnusedBytes`,
/// the difference between it and what the caller asked for. `RtlSizeHeap`
/// subtracts them and hands back **the request, to the byte** — measured on a
/// live Windows host by `rdex/tests/winapi_host_oracle.rs`, for every size from
/// 0 to a megabyte, and not merely read out of the documentation.
///
/// This allocator kept only the committed size once, and `HeapSize` therefore
/// over-reported: `HeapAlloc(20)` answered 32. That is not the harmless
/// rounding it was documented as. A guest that sizes a copy, a loop or a
/// realloc from `HeapSize` walks a different number of bytes here than it would
/// on Windows, which is a difference in the *analysis result*, not in the
/// emulator's comfort.
#[derive(Clone, Copy, Debug)]
struct Block {
    /// What the guest asked for. This is `HeapSize`'s answer.
    requested: u64,
    /// What the block actually occupies, which is the request rounded up to
    /// [`HEAP_GRANULARITY`], or the whole of a reused block whose remainder was
    /// too small to split. This is what goes back on the free list, and
    /// recording the request there instead would leak the tail on every free.
    committed: u64,
}

/// Placement without publishing ownership before fallible memory work.
struct AllocationPlan {
    address: u64,
    committed: u64,
    source: AllocationSource,
}

enum AllocationSource {
    Free {
        index: usize,
        remainder: Option<(u64, u64)>,
    },
    Bump {
        end: u64,
    },
}

impl HeapAllocator {
    pub(super) fn installed_region(&self) -> Option<(u64, u64)> {
        self.installed.then_some((self.base, self.size))
    }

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
            made: BTreeMap::new(),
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
            if super::map_install_candidate(
                engine,
                candidate,
                self.size as usize,
                Permission::READ | Permission::WRITE,
            )? {
                self.base = candidate;
                // The first granule is reserved and never handed out. The
                // handle `GetProcessHeap` returns *is* `base`, so allocating
                // there would make the heap handle and the first block
                // numerically identical: a guest that freed its own handle
                // would silently succeed instead of taking the loud path built
                // for exactly that, and a test could not tell an allocator that
                // works from one that echoes its `hHeap` argument back.
                self.brk = candidate + HEAP_GRANULARITY;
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
        self.installed && (handle == self.base || self.made.contains_key(&handle))
    }

    /// Make a heap: its handle, if there is room for one.
    pub(super) fn create(&mut self, engine: &mut GuestEngine) -> Result<Option<u64>> {
        let handle = self.allocate(engine, HEAP_GRANULARITY, true)?;
        self.made
            .extend(handle.map(|handle| (handle, BTreeSet::new())));
        Ok(handle)
    }

    /// Free a heap the program made, and all that is in it.
    pub(super) fn destroy(&mut self, handle: u64) -> bool {
        let Some(blocks) = self.made.remove(&handle) else {
            return false;
        };
        for block in blocks {
            self.free(block);
        }
        self.free(handle)
    }

    /// Note that a block is in the heap `handle`.
    pub(super) fn give(&mut self, handle: u64, block: Option<u64>) {
        if let Some(blocks) = self.made.get_mut(&handle) {
            blocks.extend(block);
        }
    }

    /// Whether a block may be in the heap `handle`.
    pub(super) fn has(&self, handle: u64, block: u64) -> bool {
        match self.made.get(&handle) {
            Some(blocks) => blocks.contains(&block),
            None => !self.made.values().any(|blocks| blocks.contains(&block)),
        }
    }

    /// The block in the heap `handle` that comes after `address`, and its size.
    pub(super) fn after(&self, handle: u64, address: u64) -> Option<(u64, u64)> {
        let blocks = self.live.keys().copied();
        let blocks = blocks.filter(|at| !self.made.contains_key(at) && self.has(handle, *at));
        let next = blocks.filter(|at| *at > address).min()?;
        Some((next, self.block_size(next)?))
    }

    /// How many blocks are in use.
    pub(super) fn count(&self) -> usize {
        self.live.len()
    }

    /// Whether `address` is the start of a block the guest currently owns.
    pub fn is_live(&self, address: u64) -> bool {
        self.live.contains_key(&address)
    }

    /// `HeapSize`'s answer for the block starting at `address`: the number of
    /// bytes the guest asked for, which is what `RtlSizeHeap` returns.
    pub fn block_size(&self, address: u64) -> Option<u64> {
        self.live.get(&address).map(|block| block.requested)
    }

    /// How many bytes the block starting at `address` really occupies.
    ///
    /// Not what `HeapSize` reports — see [`block_size`](Self::block_size) — but
    /// the number the free list and the splitter work in, and the one a test
    /// asking "did the remainder go back" has to look at.
    pub fn committed_size(&self, address: u64) -> Option<u64> {
        self.live.get(&address).map(|block| block.committed)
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

        // `checked_next_multiple_of`, not `next_multiple_of`: `bytes` is a
        // guest register, and rounding a request within 15 bytes of `u64::MAX`
        // up to the granularity overflows — a debug panic, and in release a
        // silent wrap to `0` that the free list and the bump path both service
        // as a valid zero-byte block. `None` here is the same answer as an
        // exhausted region: NULL, which is what an allocator that cannot honour
        // a request is supposed to return.
        let Some(want) = bytes.max(1).checked_next_multiple_of(HEAP_GRANULARITY) else {
            return Ok(None);
        };

        let Some(plan) = self.plan_allocation(want) else {
            return Ok(None);
        };

        if zero {
            // The whole committed block, not merely the requested prefix: the
            // bytes past the request are still bytes the guest can reach
            // without leaving its own block, and leaving the last owner's data
            // in them would make a `HEAP_ZERO_MEMORY` allocation's contents
            // depend on the allocator's rounding.
            if super::probe_work::is_active() {
                super::crt::fill(engine, plan.address, 0, plan.committed)?;
                super::probe_work::cleared(engine, plan.address, plan.committed)?;
            } else {
                engine
                    .memory
                    .write(plan.address, &vec![0u8; plan.committed as usize])?;
            }
        }

        Ok(Some(self.publish_allocation(plan, bytes)))
    }

    /// Resize the block at `address`, moving it if it has to grow past what it
    /// occupies.
    ///
    /// `Ok(None)` is the NULL `HeapReAlloc` returns when it cannot honour the
    /// request, and it comes with a guarantee the real function also gives:
    /// **the original block is untouched and still live.** A guest whose
    /// `realloc` fails keeps using the pointer it already had, and an allocator
    /// that freed the old block on the way to failing would hand it a dangling
    /// one.
    ///
    /// # What "in place" means here
    ///
    /// This allocator can only satisfy `HEAP_REALLOC_IN_PLACE_ONLY` when the
    /// new request still fits in the bytes the block already occupies — it has
    /// no coalescing free list, so it cannot absorb the neighbour the way the
    /// NT heap can. It therefore **fails some in-place grows Windows services**.
    /// That is the failing direction: the guest takes its own
    /// out-of-memory path, which is a path it has, rather than being handed a
    /// block that moved when it said it must not.
    ///
    /// # Zeroing
    ///
    /// `HEAP_ZERO_MEMORY` clears from the **old request** to the new one, which
    /// is what the host was measured to do — not from the old *committed* size,
    /// which would leave the rounding tail of the old block visible in a
    /// zero-initialised buffer.
    pub fn reallocate(
        &mut self,
        engine: &mut GuestEngine,
        address: u64,
        bytes: u64,
        zero: bool,
        in_place_only: bool,
    ) -> Result<Option<u64>> {
        let Some(block) = self.live.get(&address).copied() else {
            return Ok(None);
        };

        // Same rounding, and the same overflow refusal, as `allocate`.
        let Some(want) = bytes.max(1).checked_next_multiple_of(HEAP_GRANULARITY) else {
            return Ok(None);
        };

        if want <= block.committed {
            // It fits where it is. Give the tail back if there is enough of it
            // to be worth tracking, exactly as the splitter does on the way in.
            let remainder = block.committed - want;
            let committed = if remainder >= MIN_SPLIT_REMAINDER {
                want
            } else {
                block.committed
            };
            if zero && bytes > block.requested {
                if super::probe_work::is_active() {
                    super::crt::fill(
                        engine,
                        address + block.requested,
                        0,
                        bytes - block.requested,
                    )?;
                } else {
                    engine.memory.write(
                        address + block.requested,
                        &vec![0u8; (bytes - block.requested) as usize],
                    )?;
                }
            }
            if remainder >= MIN_SPLIT_REMAINDER {
                super::probe_work::freed(address + want, remainder);
                self.free.push((address + want, remainder));
            }
            self.live.insert(
                address,
                Block {
                    requested: bytes,
                    committed,
                },
            );
            return Ok(Some(address));
        }

        if in_place_only {
            return Ok(None);
        }

        // Plan, copy, and zero before publishing the replacement or freeing
        // the original. An error leaves allocation ownership unchanged. A
        // completed copy can still have written unowned destination bytes
        // before a later zeroing error; this is not a whole-memory rollback.
        let Some(plan) = self.plan_allocation(want) else {
            return Ok(None);
        };
        let moved = plan.address;
        let carried = block.requested.min(bytes);
        if carried > 0 {
            if super::probe_work::is_active() {
                super::crt::copy_forward(engine, moved, address, carried)?;
            } else {
                let mut contents = vec![0u8; carried as usize];
                engine.memory.read(address, &mut contents)?;
                engine.memory.write(moved, &contents)?;
            }
        }
        if zero && bytes > carried {
            if super::probe_work::is_active() {
                super::crt::fill(engine, moved + carried, 0, bytes - carried)?;
            } else {
                engine
                    .memory
                    .write(moved + carried, &vec![0u8; (bytes - carried) as usize])?;
            }
        }
        self.publish_allocation(plan, bytes);
        self.free(address);
        Ok(Some(moved))
    }

    /// Return a block. `false` means the guest freed something this heap never
    /// handed out, or freed it twice — a real bug in the code under analysis,
    /// and the caller should surface it rather than shrug.
    pub fn free(&mut self, address: u64) -> bool {
        for blocks in self.made.values_mut() {
            blocks.remove(&address);
        }
        match self.live.remove(&address) {
            Some(block) => {
                // The committed size, not the request: the tail the splitter
                // decided was not worth carving off belongs to this block, and
                // returning less than was taken would leak it.
                super::probe_work::freed(address, block.committed);
                self.free.push((address, block.committed));
                true
            }
            None => false,
        }
    }

    /// First-fit placement, retaining the free list and break until success.
    fn plan_allocation(&self, want: u64) -> Option<AllocationPlan> {
        if let Some(index) = self.free.iter().position(|&(_, size)| size >= want) {
            let (address, size) = self.free[index];
            let remainder = size - want;
            let split = remainder >= MIN_SPLIT_REMAINDER;
            Some(AllocationPlan {
                address,
                committed: if split { want } else { size },
                source: AllocationSource::Free {
                    index,
                    remainder: split.then_some((address + want, remainder)),
                },
            })
        } else {
            let end = self.brk.checked_add(want)?;
            (end <= self.base + self.size).then_some(AllocationPlan {
                address: self.brk,
                committed: want,
                source: AllocationSource::Bump { end },
            })
        }
    }

    /// Apply the unchanged plan only after its required memory work succeeds.
    fn publish_allocation(&mut self, plan: AllocationPlan, requested: u64) -> u64 {
        match plan.source {
            AllocationSource::Free { index, remainder } => {
                self.free.swap_remove(index);
                if let Some(remainder) = remainder {
                    self.free.push(remainder);
                }
            }
            AllocationSource::Bump { end } => self.brk = end,
        }
        self.live.insert(
            plan.address,
            Block {
                requested,
                committed: plan.committed,
            },
        );
        plan.address
    }
}

impl Default for HeapAllocator {
    fn default() -> Self {
        Self::new(DEFAULT_HEAP_BASE, DEFAULT_HEAP_SIZE)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use remu64::memory::{CowMemory, OwnedMemory};
    use remu64::{Engine, EngineMode};
    use std::sync::Arc;

    use crate::process_trait::VmMemory;

    /// An engine over an empty backing, which is all the allocator needs: the
    /// only time it touches guest memory is the `HEAP_ZERO_MEMORY` fill.
    fn engine() -> GuestEngine {
        let backing: VmMemory = Arc::new(OwnedMemory::new());
        Engine::new_memory(EngineMode::Mode64, CowMemory::new(backing))
    }

    /// A small installed heap at a page-aligned base of its own.
    fn heap(engine: &mut GuestEngine, size: u64) -> HeapAllocator {
        let mut heap = HeapAllocator::new(DEFAULT_HEAP_BASE, size);
        heap.install(engine).expect("nothing else is mapped");
        heap
    }

    fn overlaps(a: u64, a_size: u64, b: u64, b_size: u64) -> bool {
        a < b + b_size && b < a + a_size
    }

    #[test]
    fn the_heap_handle_is_not_also_the_first_block() {
        let mut engine = engine();
        let mut heap = heap(&mut engine, 0x1000);

        let first = heap.allocate(&mut engine, 16, false).unwrap().unwrap();
        assert_ne!(
            first,
            heap.handle(),
            "the first allocation must not land on the address GetProcessHeap returns, or a \
             guest freeing its own heap handle would silently succeed"
        );
        assert!(
            !heap.is_live(heap.handle()),
            "the reserved granule is never a live block"
        );
    }

    #[test]
    fn a_freed_block_is_reused_by_the_next_allocation_of_the_same_size() {
        let mut engine = engine();
        let mut heap = heap(&mut engine, 0x1000);

        let first = heap.allocate(&mut engine, 32, false).unwrap().unwrap();
        assert!(heap.free(first));
        let second = heap.allocate(&mut engine, 32, false).unwrap().unwrap();

        assert_eq!(
            first, second,
            "a free block that fits must be reused rather than bumping the break"
        );
    }

    #[test]
    fn a_reused_block_keeps_the_committed_tail_but_still_reports_the_request() {
        let mut engine = engine();
        let mut heap = heap(&mut engine, 0x1000);

        // 48 bytes freed, then 32 asked for: the 16-byte remainder is below
        // MIN_SPLIT_REMAINDER, so the whole 48 is committed to the block.
        //
        // Both numbers matter and they are different numbers. The free list has
        // to get 48 back or the tail leaks; `HeapSize` has to say 32, because
        // that is what RtlSizeHeap says — see `heap_size_reports_the_requested_\
        // size_exactly_as_the_host_does` in `tests/winapi_host_oracle.rs`, which
        // measured it against the real function.
        let big = heap.allocate(&mut engine, 48, false).unwrap().unwrap();
        assert!(heap.free(big));
        let reused = heap.allocate(&mut engine, 32, false).unwrap().unwrap();

        assert_eq!(reused, big);
        assert_eq!(
            heap.committed_size(reused),
            Some(48),
            "a remainder too small to split is committed to the block"
        );
        assert_eq!(
            heap.block_size(reused),
            Some(32),
            "but HeapSize reports the request, which is what Windows reports"
        );

        // And the tail really did come back: freeing the block and asking for
        // all 48 again must reuse it rather than bump the break.
        assert!(heap.free(reused));
        let again = heap.allocate(&mut engine, 48, false).unwrap().unwrap();
        assert_eq!(
            again, big,
            "the whole 48-byte block must go back on the free list, not just the 32 reported"
        );
    }

    #[test]
    fn a_split_remainder_becomes_a_second_usable_block() {
        let mut engine = engine();
        let mut heap = heap(&mut engine, 0x1000);

        // 128 freed, 32 taken: the 96-byte remainder is well above
        // MIN_SPLIT_REMAINDER, so it goes back on the free list and the next
        // request must come out of it rather than off the break.
        let big = heap.allocate(&mut engine, 128, false).unwrap().unwrap();
        assert!(heap.free(big));

        let head = heap.allocate(&mut engine, 32, false).unwrap().unwrap();
        assert_eq!(head, big);
        assert_eq!(
            heap.committed_size(head),
            Some(32),
            "the block was split, so only the request is committed to it"
        );

        let tail = heap.allocate(&mut engine, 32, false).unwrap().unwrap();
        assert_eq!(
            tail,
            big + 32,
            "the split remainder must be handed out next, not fresh address space"
        );
        assert!(
            !overlaps(head, 32, tail, 32),
            "two live blocks must never overlap"
        );
    }

    #[test]
    fn freeing_the_same_block_twice_is_refused() {
        let mut engine = engine();
        let mut heap = heap(&mut engine, 0x1000);

        let block = heap.allocate(&mut engine, 16, false).unwrap().unwrap();
        assert!(heap.free(block), "the first free owns the block");
        assert!(
            !heap.free(block),
            "a double free must be reported so the caller can fail the run"
        );
    }

    #[test]
    fn freeing_a_pointer_this_heap_never_handed_out_is_refused() {
        let mut engine = engine();
        let mut heap = heap(&mut engine, 0x1000);

        let block = heap.allocate(&mut engine, 64, false).unwrap().unwrap();
        assert!(
            !heap.free(block + 8),
            "an interior pointer is not a block start"
        );
        assert!(!heap.free(0xdead_beef), "nor is an address from nowhere");
        let handle = heap.handle();
        assert!(!heap.free(handle), "nor is the heap handle itself");
        assert!(
            heap.is_live(block),
            "a refused free must leave the real block alone"
        );
    }

    #[test]
    fn a_request_larger_than_the_region_returns_null_rather_than_a_pointer() {
        let mut engine = engine();
        let mut heap = heap(&mut engine, 0x1000);

        assert_eq!(
            heap.allocate(&mut engine, 0x1_0000, false).unwrap(),
            None,
            "exhaustion is NULL, which is the documented answer and the guest's own OOM path"
        );
        // The failed request must not have moved the break: a small one after
        // it still succeeds.
        assert!(heap.allocate(&mut engine, 16, false).unwrap().is_some());
    }

    #[test]
    fn exhausting_the_region_one_block_at_a_time_ends_in_null() {
        let mut engine = engine();
        let mut heap = heap(&mut engine, 0x1000);

        let mut handed_out = 0u64;
        while heap.allocate(&mut engine, 256, false).unwrap().is_some() {
            handed_out += 1;
            assert!(handed_out <= 0x1000 / 256, "the region cannot be endless");
        }
        assert!(handed_out > 0, "the region must serve at least one block");
    }

    #[test]
    fn a_size_that_overflows_the_granularity_rounding_returns_null() {
        let mut engine = engine();
        let mut heap = heap(&mut engine, 0x1000);

        // The value a corrupt length field produces. `next_multiple_of` would
        // panic in debug and wrap to 0 in release, and a `want` of 0 is
        // serviceable by both the free list and the bump path - two guest
        // pointers aliasing, from a request that cannot possibly be honoured.
        for bytes in [u64::MAX, u64::MAX - 14, u64::MAX / 2 + 1] {
            assert_eq!(
                heap.allocate(&mut engine, bytes, false).unwrap(),
                None,
                "a {:#x}-byte request must fail, not wrap into a valid-looking address",
                bytes
            );
        }

        // Nothing was recorded and the break did not move: an ordinary
        // allocation afterwards still behaves.
        let block = heap.allocate(&mut engine, 16, false).unwrap().unwrap();
        assert_eq!(heap.block_size(block), Some(16));
    }

    #[test]
    fn an_overflowing_size_cannot_alias_a_free_block() {
        let mut engine = engine();
        let mut heap = heap(&mut engine, 0x1000);

        // The release-mode failure in full: with a free block available, a
        // wrapped `want` of 0 matched it, handed its address back, and pushed
        // the same address onto the free list - live and free at once.
        let block = heap.allocate(&mut engine, 64, false).unwrap().unwrap();
        assert!(heap.free(block));

        assert_eq!(heap.allocate(&mut engine, u64::MAX, false).unwrap(), None);

        let reused = heap.allocate(&mut engine, 64, false).unwrap().unwrap();
        assert_eq!(reused, block, "the free block must still be intact");
        assert_eq!(heap.block_size(reused), Some(64));
    }

    #[test]
    fn a_zero_byte_request_still_gets_a_distinct_non_null_address() {
        let mut engine = engine();
        let mut heap = heap(&mut engine, 0x1000);

        let first = heap.allocate(&mut engine, 0, false).unwrap().unwrap();
        let second = heap.allocate(&mut engine, 0, false).unwrap().unwrap();

        assert_ne!(first, 0);
        assert_ne!(
            first, second,
            "RtlAllocateHeap(0) hands out distinct blocks"
        );
    }

    #[test]
    fn heap_zero_memory_clears_what_the_previous_owner_left() {
        let mut engine = engine();
        let mut heap = heap(&mut engine, 0x1000);

        let block = heap.allocate(&mut engine, 32, false).unwrap().unwrap();
        engine.memory.write(block, &[0xAA; 32]).unwrap();
        assert!(heap.free(block));

        let reused = heap.allocate(&mut engine, 32, true).unwrap().unwrap();
        assert_eq!(
            reused, block,
            "the test only means anything if it is reused"
        );

        let mut bytes = [0xFFu8; 32];
        engine.memory.read(reused, &mut bytes).unwrap();
        assert_eq!(bytes, [0u8; 32], "HEAP_ZERO_MEMORY must clear the payload");
    }

    /// The bookkeeping half of a shrink, which the host oracle cannot see.
    ///
    /// `rdex/tests/winapi_host_oracle.rs` compares what a guest observes —
    /// the pointer, `HeapSize`, the contents. It cannot observe whether the
    /// bytes a shrink gave up went back on the free list, because the real
    /// heap's free list is not observable either. Recording only the request
    /// there would leak the tail on every realloc, so it is checked here the
    /// only way it can be: by asking for the tail back.
    #[test]
    fn a_shrink_returns_the_tail_to_the_free_list() {
        let mut engine = engine();
        let mut heap = heap(&mut engine, 0x1000);

        let block = heap.allocate(&mut engine, 256, false).unwrap().unwrap();
        let shrunk = heap
            .reallocate(&mut engine, block, 20, false, false)
            .unwrap()
            .unwrap();
        assert_eq!(shrunk, block, "20 bytes still fit where 256 were");
        assert_eq!(
            heap.block_size(shrunk),
            Some(20),
            "HeapSize answers the request, not the granularity rounding"
        );
        assert_eq!(
            heap.committed_size(shrunk),
            Some(32),
            "and the block itself keeps only the rounded-up request"
        );

        // The 224 bytes it gave up must be usable again, at the address they
        // were given up from.
        let tail = heap.allocate(&mut engine, 224, false).unwrap().unwrap();
        assert_eq!(
            tail,
            block + 32,
            "the tail of a shrunk block must go back on the free list rather than leak"
        );
    }

    /// The other half: a grow that has to move must not free the old block
    /// before the new one exists.
    #[test]
    fn a_failed_grow_leaves_the_original_block_live() {
        let mut engine = engine();
        let mut heap = heap(&mut engine, 0x1000);

        let block = heap.allocate(&mut engine, 64, false).unwrap().unwrap();
        engine.memory.write(block, &[0xAA; 64]).unwrap();

        assert_eq!(
            heap.reallocate(&mut engine, block, 0x1_0000, false, false)
                .unwrap(),
            None,
            "a request larger than the region cannot be honoured"
        );
        assert!(
            heap.is_live(block),
            "and the guest keeps the pointer it already had — freeing it on the way to \
             failing would hand back a dangling one"
        );
        assert_eq!(heap.block_size(block), Some(64));

        let mut bytes = [0u8; 64];
        engine.memory.read(block, &mut bytes).unwrap();
        assert_eq!(bytes, [0xAA; 64], "with its contents untouched");
    }

    #[test]
    fn a_handle_this_heap_did_not_issue_is_not_owned() {
        let mut engine = engine();
        let heap = heap(&mut engine, 0x1000);

        assert!(heap.owns_handle(heap.handle()));
        assert!(!heap.owns_handle(0), "a null handle is never accepted");
        assert!(!heap.owns_handle(heap.handle() + 16));
    }

    #[test]
    fn an_uninstalled_heap_owns_nothing_and_allocates_nothing() {
        let mut engine = engine();
        let mut heap = HeapAllocator::new(DEFAULT_HEAP_BASE, 0x1000);

        assert!(!heap.owns_handle(DEFAULT_HEAP_BASE));
        assert_eq!(heap.allocate(&mut engine, 16, false).unwrap(), None);
    }
}

#[cfg(all(test, feature = "oracle"))]
#[path = "heap/work_scope_tests.rs"]
mod work_scope_tests;
