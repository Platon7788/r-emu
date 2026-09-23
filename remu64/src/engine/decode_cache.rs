//! A decode cache that cannot go stale, because it re-reads the bytes.
//!
//! # What is cached, and what is deliberately not
//!
//! `cargo xtask bench` puts `Decoder::with_ip` plus `decode()` at 23 ns of a
//! 62 ns interpreted instruction on the reference host — the largest single
//! term in the model in `benches/perf.recorded`. This module removes that term
//! for an address the engine has executed before, and **removes nothing else**.
//!
//! In particular it does **not** remove the fetch, the two permission checks,
//! the `on_fetch` hook, or the fault offers that any of those can raise. That
//! is not a missed optimisation; it is the design. A cache hit here happens
//! *after* the bytes for this instruction have been read through
//! [`ExecutionContext::fetch_with_hooks`](super::ExecutionContext) and after
//! [`check_executable`](super::ExecutionContext) has agreed that the page may
//! still be executed. Skipping either would mean a page that was unmapped, or
//! made non-executable, between two executions of the same address would go on
//! executing — which is a security hole invented by an optimisation, and
//! `remu64/tests/mem_fault_test.rs` and `decode_cache_test.rs` both refuse it.
//!
//! # Why this is a validated cache and not an invalidated one
//!
//! The usual shape is a cache plus a list of events that flush it. That shape
//! is wrong here, and the reason is structural rather than a matter of effort.
//!
//! [`Engine::memory`](crate::Engine::memory) is a **public field** over a
//! **public trait**. Everything below can change the bytes at a guest address,
//! and the engine is told about none of it:
//!
//! * [`MemoryTrait::write`](crate::memory::MemoryTrait::write) and the
//!   `write_u8`/`u16`/`u32`/`u64` helpers that funnel into it — the path guest
//!   stores take, and the path a host takes between runs.
//! * [`MemoryTrait::write_code`](crate::memory::MemoryTrait::write_code), which
//!   ignores [`Permission`](crate::memory::Permission) entirely.
//! * [`MemoryTrait::map`](crate::memory::MemoryTrait::map) — an address that
//!   was unmapped acquires bytes; on
//!   [`CowMemory`](crate::memory::CowMemory) it can also shadow a base region.
//! * [`MemoryTrait::unmap`](crate::memory::MemoryTrait::unmap) — the bytes go
//!   away, and a later `map` can put different ones at the same address.
//! * [`MemoryTrait::protect`](crate::memory::MemoryTrait::protect) — the bytes
//!   are unchanged but whether they may be *fetched or executed* is not.
//! * [`MemoryTrait::find_region_mut`](crate::memory::MemoryTrait::find_region_mut),
//!   which hands out a `&mut [u8]` that, by its own documentation, "bypasses
//!   `permissions` entirely". Nothing about a write through it resembles a call
//!   the engine could hook.
//! * [`CowMemory`](crate::memory::CowMemory)'s overlay: a page first read from
//!   the base and later copied into the overlay has the **same address and
//!   different bytes**, and `reset_to_base` moves it back again.
//! * A `MemoryTrait` implemented outside this crate. The trait is public, and
//!   `remu64-protocol` exists so that the bytes can live in another process.
//!   Such a backing can answer differently on two reads with no local call at
//!   all, so there is no event to hook even in principle.
//!
//! and every one of those is reachable from a [`HookManager`](crate::HookManager)
//! too, because a hook holds `&mut Engine` and therefore holds the memory.
//!
//! An invalidation list would have to be complete over all of that, stay
//! complete as the trait gains implementors outside this crate, and be right
//! about a backing whose bytes change with no call at all. It cannot be.
//!
//! So the cache validates instead. The bytes an entry decoded are stored beside
//! the decoded instruction, and a lookup only hits if the bytes just fetched
//! are **byte-for-byte the same**. Every path above changes those bytes or
//! makes the fetch fail, and either way the hit does not happen. The cost is a
//! comparison of at most 15 bytes that are already in a register file or L1 —
//! against a decode that `perf.recorded` measures at 23 ns.
//!
//! # The rest of the decode's inputs, and where each is pinned
//!
//! A decode is a function of exactly four things, all of which are accounted
//! for:
//!
//! | input | how the cache handles it |
//! |---|---|
//! | the bytes | stored and compared, above |
//! | the instruction pointer | the key; `Decoder::with_ip` folds it into RIP-relative operands and into `Instruction::ip()` |
//! | the bitness | stored once on the cache; a change empties it (see [`DecodeCache::lookup`]) |
//! | `DecoderOptions` | `DecoderOptions::NONE`, a constant at the single call site |
//!
//! The bitness cannot actually change for a live engine — `Engine::mode` is
//! private and has no setter, only [`Engine::mode`](crate::Engine::mode) to
//! read it — so that row is a refusal for a property that holds today rather
//! than a flush that fires. It is written as a check anyway, because "a private
//! field nobody sets" is the kind of premise that stops being true in a diff
//! that has no reason to think about this file.
//!
//! # Shape
//!
//! Direct-mapped, [`CACHE_ENTRIES`] entries of exactly 64 bytes, indexed by the
//! low bits of the address. Direct-mapped rather than associative because the
//! whole budget is the 23 ns a decode costs and a hit has to come in well under
//! it; a set-associative probe would spend a good part of the win looking for
//! the entry. Indexed by the *low* bits because instruction starts are one to
//! fifteen bytes apart, so the low bits of a program's addresses are the dense
//! ones.
//!
//! The table is allocated on first use and never grows, so an [`Engine`] that
//! never executes anything never pays for it.

use iced_x86::Instruction;

/// The longest an x86-64 instruction can be — SDM Vol. 2 §2.3.11. An entry
/// stores the whole of the instruction it decoded, so this is how wide its byte
/// array has to be.
const MAX_INSTRUCTION_LEN: usize = 15;

/// How many entries the table holds.
///
/// 4096, which is 256 KB at 64 bytes an entry, and the number is a measurement
/// rather than a round figure. The bench's `straight_line` workload is a
/// 1025-instruction loop spanning 3082 bytes of code; at 4096 entries indexed
/// by the low bits of the address it takes 3082 distinct slots and collides
/// with itself not at all, and at 1024 entries it collides three deep and the
/// cache stops working on exactly the shape a real function has.
/// `benches/perf.recorded` carries the A/B.
///
/// Must be a power of two: [`DecodeCache::index`] masks rather than divides.
const CACHE_ENTRIES: usize = 4096;

/// One cached decode: the address, the bytes it decoded from, and the result.
///
/// Laid out so that the whole entry is 64 bytes — one cache line — with
/// `Instruction` at 40, the address at 8, the bytes at 15 and the length at 1.
/// A lookup that misses therefore touches exactly one line, and a lookup that
/// hits touches exactly one line.
#[derive(Clone, Copy)]
struct Entry {
    /// What `Decoder::decode` returned for `bytes[..len]` at `ip`.
    inst: Instruction,
    /// The guest address this entry is for. Only meaningful when `len > 0`.
    ip: u64,
    /// The instruction's own bytes — not the fetch window, which is up to 16
    /// bytes and mostly belongs to the *next* instruction. Comparing the
    /// window would miss no staleness but would refuse hits that are perfectly
    /// good, every time a following instruction was patched.
    bytes: [u8; MAX_INSTRUCTION_LEN],
    /// The instruction's length, and the empty marker: **zero means unused**.
    /// A decoded instruction is at least one byte, and the one place that could
    /// produce a zero — iced reporting `InvalidInstruction` with nothing
    /// consumed — is not cached at all.
    len: u8,
}

/// The layout claim in this module's documentation, checked by the compiler
/// rather than asserted in prose. If a future `iced_x86` grows `Instruction`,
/// this says so — as a build failure, in the diff that raises the dependency —
/// instead of the cache quietly costing two lines a lookup.
///
/// It was a `#[test]` until wave 6 task HYG, which is to say it was a fact
/// that only held if someone ran the tests. At item scope it holds for every
/// build, including a consumer's.
const _: () = assert!(std::mem::size_of::<Entry>() == 64);

impl Default for Entry {
    fn default() -> Self {
        Self {
            inst: Instruction::default(),
            ip: 0,
            bytes: [0; MAX_INSTRUCTION_LEN],
            len: 0,
        }
    }
}

/// The decode cache of one [`Engine`](crate::Engine).
///
/// See the module documentation for why it validates rather than invalidates.
pub(crate) struct DecodeCache {
    /// Empty until the first insert. `Vec` rather than a boxed array because
    /// 256 KB is not a stack allocation.
    entries: Vec<Entry>,
    /// The decoder bitness every entry in `entries` was decoded at. Meaningless
    /// while `entries` is empty.
    bitness: u32,
}

/// Cloning an engine gives the clone an **empty** cache, not a copy of this
/// one.
///
/// The cache is derived state: every entry in it can be reconstructed by
/// decoding the bytes again, and a lookup that misses is a decode, which is
/// what the clone would have done anyway. Copying it would make
/// `Engine::clone` cost 256 KB of `memcpy` — and `remu64-tui` clones an engine
/// every few instructions so that seeking backwards does not mean replaying
/// from zero, which is precisely the caller that must not pay for this.
impl Clone for DecodeCache {
    fn clone(&self) -> Self {
        Self::new()
    }
}

impl Default for DecodeCache {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Debug for DecodeCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DecodeCache")
            .field("entries", &self.entries.len())
            .field("bitness", &self.bitness)
            .finish()
    }
}

impl DecodeCache {
    /// An empty cache that has not allocated its table yet.
    pub(crate) const fn new() -> Self {
        Self {
            entries: Vec::new(),
            bitness: 0,
        }
    }

    /// Which slot an address lives in. Masking, not modulo: [`CACHE_ENTRIES`]
    /// is a power of two.
    #[inline]
    fn index(ip: u64) -> usize {
        (ip as usize) & (CACHE_ENTRIES - 1)
    }

    /// The instruction previously decoded at `ip`, **if the bytes still agree**.
    ///
    /// `window` is what the engine has just fetched at `ip` — at least one byte
    /// and in general more than the instruction, since a fetch reads up to a
    /// 16-byte lookahead. A hit requires the entry's whole instruction to fit
    /// inside that window and to match it byte for byte; a window shorter than
    /// the cached instruction (the first chunk of a page-straddling fetch)
    /// misses and the caller fetches on, which is correct rather than merely
    /// safe.
    ///
    /// Returns `None` on a cold table, a different address in the slot, a
    /// different bitness, or any byte that differs. Every one of the paths in
    /// this module's list arrives here as one of those.
    #[inline]
    pub(crate) fn lookup(&self, ip: u64, bitness: u32, window: &[u8]) -> Option<Instruction> {
        if self.bitness != bitness {
            // Includes the cold-table case, where `bitness` is 0 and no real
            // decode width is.
            return None;
        }
        let entry = self.entries.get(Self::index(ip))?;
        let len = entry.len as usize;
        if len == 0 || entry.ip != ip {
            return None;
        }
        // `get` rather than indexing: `len` is at most 15 by construction, but
        // `window` is whatever the caller accumulated, and a window shorter
        // than the cached instruction is an ordinary miss and not a panic.
        let seen = window.get(..len)?;
        if seen != &entry.bytes[..len] {
            return None;
        }
        Some(entry.inst)
    }

    /// Record that `bytes` at `ip` decode to `inst` at `bitness`.
    ///
    /// `bytes` must be the instruction's own bytes — `inst.len()` of them.
    /// Anything longer than [`MAX_INSTRUCTION_LEN`] is silently not cached: the
    /// x86-64 encoding cannot produce one, and refusing to store it is the
    /// behaviour that stays correct if that ever stops being true.
    ///
    /// Changing the bitness empties the table rather than mixing two decode
    /// widths under one set of keys. See the module documentation for why that
    /// cannot happen today and is checked anyway.
    #[inline]
    pub(crate) fn insert(
        &mut self,
        ip: u64,
        bitness: u32,
        len: usize,
        bytes: &[u8; MAX_INSTRUCTION_LEN],
        inst: Instruction,
    ) {
        if len == 0 || len > MAX_INSTRUCTION_LEN {
            return;
        }
        if self.entries.len() != CACHE_ENTRIES || self.bitness != bitness {
            self.reset(bitness);
        }
        let slot = Self::index(ip);
        let Some(entry) = self.entries.get_mut(slot) else {
            // Unreachable: `index` masks into `0..CACHE_ENTRIES` and `reset`
            // has just sized the table to that. A cache is an optimisation, so
            // the answer to an impossible state here is to store nothing rather
            // than to fail a run that is otherwise perfectly correct.
            return;
        };
        // One whole-struct store rather than four field stores: the entry is
        // exactly a cache line, and writing it in one piece is what lets the
        // compiler emit a contiguous sequence instead of four scattered ones.
        // The bytes are copied at a *fixed* width for the same reason — a
        // `copy_from_slice` of a runtime length is a `memcpy` call, and this
        // runs once per decoded instruction.
        *entry = Entry {
            inst,
            ip,
            bytes: *bytes,
            len: len as u8,
        };
    }

    /// Allocate (or re-allocate) the table for `bitness`, discarding whatever
    /// was in it.
    ///
    /// Out of line and marked cold: it runs once per engine that executes
    /// anything, and never again unless the decode width changes, which
    /// `Engine` has no way to do. Keeping it out of [`Self::insert`] keeps the
    /// 256 KB `resize` off the path that runs once per instruction.
    #[cold]
    #[inline(never)]
    fn reset(&mut self, bitness: u32) {
        self.entries.clear();
        self.entries.resize(CACHE_ENTRIES, Entry::default());
        self.bitness = bitness;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use iced_x86::{Decoder, DecoderOptions};

    /// `inc rax`, three bytes.
    const INC_RAX: [u8; 3] = [0x48, 0xFF, 0xC0];
    /// `inc rbx`, three bytes, differing from `INC_RAX` in one byte.
    const INC_RBX: [u8; 3] = [0x48, 0xFF, 0xC3];

    fn decode_at(bytes: &[u8], ip: u64, bitness: u32) -> Instruction {
        let mut decoder = Decoder::with_ip(bitness, bytes, ip, DecoderOptions::NONE);
        decoder.decode()
    }

    /// `insert` takes a fixed-width buffer and a length, the way the engine's
    /// decode loop has them; these tests think in slices.
    fn insert(cache: &mut DecodeCache, ip: u64, bitness: u32, bytes: &[u8], inst: Instruction) {
        let mut buf = [0u8; MAX_INSTRUCTION_LEN];
        let n = bytes.len().min(MAX_INSTRUCTION_LEN);
        buf[..n].copy_from_slice(&bytes[..n]);
        cache.insert(ip, bitness, bytes.len(), &buf, inst);
    }

    // `an_entry_is_one_cache_line` was here. It is now the `const _: () =
    // assert!(size_of::<Entry>() == 64)` beside `Entry` itself: the same
    // claim, checked by every build instead of by every test run.

    #[test]
    fn a_cold_cache_allocates_nothing_and_hits_nothing() {
        let cache = DecodeCache::new();
        assert_eq!(cache.entries.capacity(), 0);
        assert!(cache.lookup(0x1000, 64, &INC_RAX).is_none());
    }

    #[test]
    fn the_same_bytes_hit_and_different_bytes_do_not() {
        let mut cache = DecodeCache::new();
        let inst = decode_at(&INC_RAX, 0x1000, 64);
        insert(&mut cache, 0x1000, 64, &INC_RAX, inst);

        let hit = cache.lookup(0x1000, 64, &INC_RAX).expect("same bytes hit");
        assert_eq!(hit.code(), inst.code());

        // One byte different at the same address: the whole point.
        assert!(cache.lookup(0x1000, 64, &INC_RBX).is_none());
    }

    #[test]
    fn a_longer_window_hits_and_a_shorter_one_does_not() {
        let mut cache = DecodeCache::new();
        let inst = decode_at(&INC_RAX, 0x1000, 64);
        insert(&mut cache, 0x1000, 64, &INC_RAX, inst);

        // A real fetch window is 16 bytes and the instruction is 3 of them.
        let mut window = [0u8; 16];
        window[..3].copy_from_slice(&INC_RAX);
        assert!(cache.lookup(0x1000, 64, &window).is_some());

        // The first chunk of a straddling fetch can be shorter than the cached
        // instruction. That is a miss, not a panic and not a partial match.
        assert!(cache.lookup(0x1000, 64, &INC_RAX[..2]).is_none());
        assert!(cache.lookup(0x1000, 64, &[]).is_none());
    }

    #[test]
    fn a_different_address_in_the_same_slot_misses() {
        let mut cache = DecodeCache::new();
        let inst = decode_at(&INC_RAX, 0x1000, 64);
        insert(&mut cache, 0x1000, 64, &INC_RAX, inst);

        // Two addresses one table-size apart share a slot, and the tag is what
        // keeps them apart.
        let aliased = 0x1000 + CACHE_ENTRIES as u64;
        assert_eq!(DecodeCache::index(aliased), DecodeCache::index(0x1000));
        assert!(cache.lookup(aliased, 64, &INC_RAX).is_none());
    }

    #[test]
    fn a_different_bitness_empties_the_cache() {
        let mut cache = DecodeCache::new();
        insert(
            &mut cache,
            0x1000,
            64,
            &INC_RAX,
            decode_at(&INC_RAX, 0x1000, 64),
        );
        assert!(cache.lookup(0x1000, 64, &INC_RAX).is_some());
        assert!(cache.lookup(0x1000, 32, &INC_RAX).is_none());

        insert(
            &mut cache,
            0x2000,
            32,
            &INC_RAX,
            decode_at(&INC_RAX, 0x2000, 32),
        );
        assert!(cache.lookup(0x2000, 32, &INC_RAX).is_some());
        // The 64-bit entry is gone rather than sitting there under a key that
        // no longer describes it.
        assert!(cache.lookup(0x1000, 64, &INC_RAX).is_none());
    }

    #[test]
    fn an_overlong_or_empty_instruction_is_not_cached() {
        let mut cache = DecodeCache::new();
        let inst = decode_at(&INC_RAX, 0x1000, 64);
        insert(&mut cache, 0x1000, 64, &[], inst);
        assert!(cache.lookup(0x1000, 64, &INC_RAX).is_none());

        let too_long = [0x90u8; MAX_INSTRUCTION_LEN + 1];
        insert(&mut cache, 0x1000, 64, &too_long, inst);
        assert!(cache.lookup(0x1000, 64, &too_long).is_none());
    }

    #[test]
    fn a_clone_starts_empty() {
        let mut cache = DecodeCache::new();
        insert(
            &mut cache,
            0x1000,
            64,
            &INC_RAX,
            decode_at(&INC_RAX, 0x1000, 64),
        );
        let clone = cache.clone();
        assert!(clone.lookup(0x1000, 64, &INC_RAX).is_none());
        assert_eq!(clone.entries.capacity(), 0);
        // ...and the original is untouched.
        assert!(cache.lookup(0x1000, 64, &INC_RAX).is_some());
    }

    #[test]
    fn a_full_length_instruction_round_trips() {
        // 15 bytes is the longest the entry can hold; make sure the boundary
        // stores and compares rather than truncating.
        let bytes = [0xAAu8; MAX_INSTRUCTION_LEN];
        let inst = decode_at(&INC_RAX, 0x1000, 64);
        let mut cache = DecodeCache::new();
        insert(&mut cache, 0x1000, 64, &bytes, inst);
        assert!(cache.lookup(0x1000, 64, &bytes).is_some());

        let mut last_byte_changed = bytes;
        last_byte_changed[MAX_INSTRUCTION_LEN - 1] = 0xBB;
        assert!(cache.lookup(0x1000, 64, &last_byte_changed).is_none());
    }
}
