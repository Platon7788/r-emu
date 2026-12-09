//! The memory model, checked against a reference model on random sequences.
//!
//! `tests/mem_fault_test.rs` pins this surface by example, and examples were
//! enough to find the two bugs that motivated it — the mapped-but-unreadable
//! conflation and the overlay read bypass — because someone went looking. What
//! examples cannot do is cover the *sequences*: `CowMemory` is a state machine
//! whose overlay, its base, and three mapping operations that only ever edit
//! the overlay interact in ways nobody writes a test for until it breaks. A
//! page copied in by a failed write, then re-protected, then unmapped, then
//! read, is four lines nobody would think to write and exactly the shape a
//! property test produces on its own.
//!
//! # What is asserted
//!
//! Every operation's result is compared against the reference model, and a
//! failure is compared on **kind, address and size**, not merely on being a
//! failure. That triple is a contract, not a diagnostic: [`MemoryTrait::read`]
//! and [`MemoryTrait::write`] promise the **first byte that could not be
//! satisfied** and **how many bytes were still wanted from there**, the engine
//! forwards both to `on_mem_fault`/`on_prot_fault` verbatim, and a repair hook
//! maps or re-protects the page the error names. A fault that names the access
//! base instead of the offending page sends a hook off repairing the wrong
//! thing, so "it failed" is not the assertion worth making.
//!
//! After every operation the whole address space is re-probed —
//! `is_mapped`, `permissions` and a full-page read per page — so a divergence
//! is caught at the operation that caused it rather than at whichever later
//! operation happened to observe it.
//!
//! # It has been shown to fail
//!
//! A property test nobody has watched fail is an untested test, so both of the
//! bugs that motivated this file were put back and the test was made to catch
//! them. Each was found within twenty cases and shrank to a single operation:
//!
//! - **The readability probe standing in for a presence check.** `copy_page`
//!   deciding "is this page in the base?" with `base.read(page, &mut [0; 1])
//!   .is_ok()` instead of `base.is_mapped(page)`. Counterexample: a base whose
//!   first page is mapped `-w-`, and `protect(0x10000, 0x1000, ..)`. The probe
//!   fails, the page is called absent, `ensure_overlay_covers_base` swallows the
//!   `UnmappedMemory` it was never supposed to see, and the caller is told
//!   `unmapped write @0x10000 size 0x1000` instead of the truthful
//!   `denied read @0x10000 size 0x1000` — the wrong hook, and a repair that
//!   would map over a live base region. (`unmap` used to reach the same probe;
//!   it no longer does — it refuses a base-backed page before copying anything
//!   — so `protect` is now the operation that exposes this.)
//! - **The overlay read bypass.** Dropping `CowMemory::read`'s `READ` check on
//!   the overlay branch. Counterexample: `map(0x12000, 0x1000, -w-)`, then read
//!   the page — 4096 bytes handed back from a page with no read permission.
//!
//! # What is deliberately not covered
//!
//! [`CowMemory::write`] documents one exception to the address convention: when
//! `copy_page` faults on a byte *outside* `[addr, addr + data.len())`,
//! `restate_fault` substitutes the access base. That case cannot arise here and
//! is excluded rather than modelled. It needs a base whose presence or
//! permissions change *within* a page, and an [`OwnedMemory`] base cannot have
//! one: `map`, `unmap` and `protect` all run `assert_valid_region`, so every
//! region boundary and every permission change is page-aligned, and `carve`
//! only ever cuts where those operations ask. With a page-uniform base,
//! `copy_page` always faults at the page containing the first unsatisfied byte,
//! and `restate_fault` always yields that byte — the general rule. The
//! exception is pinned by example in `mem_fault_test.rs`, over a base built to
//! hold two regions inside one page.
//!
//! Also out of scope: partial-page base regions (same reason), `write_code`
//! (it bypasses the permission checks this file is about), and `find_region`,
//! which is documented as an optimization that may return `None` for a valid
//! address and so has no single right answer to compare.

use proptest::prelude::*;
use proptest::test_runner::TestRunner;
use remu64::memory::MemoryTrait;
use remu64::{AccessKind, CowMemory, EmulatorError, OwnedMemory, Permission};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

/// Page size under test. Deliberately the real [`remu64::DEFAULT_PAGE_SIZE`]
/// rather than something small: `CowMemory`'s bloom filter hashes
/// `page_addr >> 12`, so pages closer together than `0x1000` all collide onto
/// one bit and the filter degenerates into "always maybe". A false negative
/// there is precisely the overlay-read-bypass bug class, so the pages have to
/// be far enough apart for the filter to be able to answer "no".
const PS: u64 = 0x1000;

/// Four pages is enough for every shape that matters — a hole between two
/// mapped pages, an access straddling one boundary, an access straddling two —
/// and small enough that a counterexample is readable.
const NPAGES: usize = 4;

const SPACE: u64 = NPAGES as u64 * PS;

/// Somewhere non-zero, so a stray zero address in a counterexample is
/// obviously wrong rather than plausibly page 0.
const ORIGIN: u64 = 0x1_0000;

type Cow = CowMemory<OwnedMemory<PS>, PS>;

/// The clone property needs a base that can be cloned; `OwnedMemory` cannot
/// (its hint is an atomic), and a shared base is how `rdex` builds one anyway.
type SharedCow = CowMemory<std::sync::Arc<OwnedMemory<PS>>, PS>;

/// The byte the base holds at `addr`.
///
/// Always has its high bit set, so the three sources of a byte stay
/// distinguishable in a counterexample: base content is `>= 0x80`, a
/// freshly-mapped or freshly-copied overlay page is `0x00`, and anything the
/// generator writes is in `0x01..=0x7f`.
fn base_byte(addr: u64) -> u8 {
    (addr as u8).wrapping_mul(37).wrapping_add(0x9d) | 0x80
}

fn page_index(addr: u64) -> usize {
    ((addr - ORIGIN) / PS) as usize
}

fn page_addr(index: usize) -> u64 {
    ORIGIN + index as u64 * PS
}

// ---------------------------------------------------------------------------
// The reference model
// ---------------------------------------------------------------------------

/// One page of the overlay: the permissions it carries and the bytes it holds.
#[derive(Clone)]
struct OverlayPage {
    perms: Permission,
    data: Vec<u8>,
}

/// A plain map of the address space, page by page.
///
/// Permissions are held per page rather than per byte. That is not an
/// approximation: `map`, `unmap` and `protect` all assert page alignment on
/// both address and size, so no operation can ever produce a permission
/// boundary inside a page. Bytes are held per page for the same reason the
/// implementation does — a page is the unit `copy_page` deals in.
///
/// `Clone` is a plain deep copy, which is what makes it the reference for
/// `CowMemory`'s clone: whatever sharing the implementation does between
/// clones, each one must answer exactly as an independent copy would.
#[derive(Clone)]
struct Model {
    /// The base, fixed for the life of a case: `CowMemory` exposes `base()` by
    /// shared reference only, so nothing under test can change it.
    base: [Option<Permission>; NPAGES],
    overlay: [Option<OverlayPage>; NPAGES],
}

/// What an operation produced: bytes for a read, nothing for the rest.
type Outcome = Result<Option<Vec<u8>>, EmulatorError>;

impl Model {
    fn new(base: [Option<Permission>; NPAGES]) -> Self {
        Self {
            base,
            overlay: [const { None }; NPAGES],
        }
    }

    fn is_mapped(&self, page: usize) -> bool {
        self.overlay[page].is_some() || self.base[page].is_some()
    }

    /// `CowMemory::reset_to_base`: every overlay page goes, including the
    /// ones the overlay mapped itself.
    fn reset(&mut self) {
        self.overlay = [const { None }; NPAGES];
    }

    /// Mirrors `CowMemory::permissions`: the overlay answers if it has the
    /// page, otherwise the base does.
    fn permissions(&self, page: usize) -> Result<Permission, EmulatorError> {
        if let Some(ov) = &self.overlay[page] {
            return Ok(ov.perms);
        }
        self.base[page].ok_or(EmulatorError::UnmappedMemory {
            address: page_addr(page),
            size: 1,
            kind: AccessKind::Read,
        })
    }

    /// Walk `[addr, addr + len)` a page at a time, taking bytes from the
    /// overlay where it has the page and from the base otherwise.
    ///
    /// The single fault rule for both sources: stop at the first byte that
    /// cannot be satisfied, and report every byte still wanted from there. On
    /// the base side the implementation reaches that answer the long way round
    /// — it hands the base a chunk clipped to the next overlay region, the base
    /// faults describing only the chunk, and `restate_fault` widens the size
    /// back out to the whole access — but the answer is the same, which is what
    /// this asserts.
    fn read(&self, addr: u64, len: u64) -> Outcome {
        let end = addr + len;
        let mut out = Vec::with_capacity(len as usize);
        let mut cur = addr;

        while cur < end {
            let page = page_index(cur);
            let stop = (page_addr(page) + PS).min(end);
            let perms = match &self.overlay[page] {
                Some(ov) => ov.perms,
                None => match self.base[page] {
                    Some(perms) => perms,
                    None => {
                        return Err(EmulatorError::UnmappedMemory {
                            address: cur,
                            size: (end - cur) as usize,
                            kind: AccessKind::Read,
                        });
                    }
                },
            };

            if !perms.contains(Permission::READ) {
                return Err(EmulatorError::PermissionDenied {
                    address: cur,
                    size: (end - cur) as usize,
                    kind: AccessKind::Read,
                });
            }

            for a in cur..stop {
                out.push(match &self.overlay[page] {
                    Some(ov) => ov.data[(a - page_addr(page)) as usize],
                    None => base_byte(a),
                });
            }
            cur = stop;
        }

        Ok(Some(out))
    }

    /// Bring `page` into the overlay out of the base, as `copy_page` does.
    ///
    /// Presence is asked as presence. A base page that is mapped but not
    /// readable is *not* absent: it fails with `PermissionDenied` so the fault
    /// routes to `on_prot_fault`, because mapping over a live base region would
    /// shadow it with a zeroed page at different permissions. Conflating the
    /// two is the bug this file exists to keep from coming back.
    ///
    /// The error is stated the way `copy_page` states it — at the page base,
    /// page-sized, as a `Read` — because that is what the callers see: `protect`
    /// propagates it untouched, and only `write` runs it through
    /// `restate_fault`.
    fn copy_page(&mut self, page: usize) -> Result<(), EmulatorError> {
        if self.overlay[page].is_some() {
            return Ok(());
        }
        let Some(perms) = self.base[page] else {
            return Err(EmulatorError::UnmappedMemory {
                address: page_addr(page),
                size: PS as usize,
                kind: AccessKind::Read,
            });
        };
        if !perms.contains(Permission::READ) {
            return Err(EmulatorError::PermissionDenied {
                address: page_addr(page),
                size: PS as usize,
                kind: AccessKind::Read,
            });
        }
        let start = page_addr(page);
        self.overlay[page] = Some(OverlayPage {
            perms,
            data: (start..start + PS).map(base_byte).collect(),
        });
        Ok(())
    }

    /// Mirrors `CowMemory::write`: copy the page in first, then check `WRITE`
    /// against the copy.
    ///
    /// The order is observable and deliberate. A base page that is writable but
    /// not writable-through — say `READ` only — is still copied into the
    /// overlay before the check rejects the write, and it stays there: a later
    /// `protect` now edits a real overlay page instead of having to copy one.
    /// A failed write is not a no-op.
    /// A guest store is **all-or-nothing**: a write that cannot finish commits
    /// none of itself.
    ///
    /// This model walked page by page and kept whatever fit, because that is
    /// what `MemoryTrait::write` did. The hardware does not, and since wave 6
    /// task H2-R (review finding F1) neither does the engine: a `rep movsw`
    /// whose element straddles a `PAGE_NOACCESS` boundary leaves both halves
    /// untouched on silicon, measured through the differential oracle's fault
    /// net. So the model checks the whole extent first — the same two refusals
    /// in the same order, which is what keeps the reported address and size
    /// identical — and only then copies. `copy_page` is idempotent, so the
    /// commit pass cannot fail where the check pass succeeded.
    fn write(&mut self, addr: u64, data: &[u8]) -> Outcome {
        let end = addr + data.len() as u64;

        let mut cur = addr;
        while cur < end {
            let page = page_index(cur);
            if let Err(e) = self.copy_page(page) {
                // `restate_fault(e, cur, end, Write)`. `copy_page` names the
                // page base, which is at or before `cur`, so the reported byte
                // lands inside the access only when `cur` is page-aligned and
                // is replaced by `cur` otherwise — the same answer either way.
                return Err(restate_at(e, cur, end, AccessKind::Write));
            }
            let ov = self.overlay[page].as_ref().expect("just copied in");
            if !ov.perms.contains(Permission::WRITE) {
                return Err(EmulatorError::PermissionDenied {
                    address: cur,
                    size: (end - cur) as usize,
                    kind: AccessKind::Write,
                });
            }
            cur = (page_addr(page) + PS).min(end);
        }

        let mut cur = addr;
        while cur < end {
            let page = page_index(cur);
            let ov = self.overlay[page].as_mut().expect("checked above");
            let stop = (page_addr(page) + PS).min(end);
            for a in cur..stop {
                ov.data[(a - page_addr(page)) as usize] = data[(a - addr) as usize];
            }
            cur = stop;
        }

        Ok(None)
    }

    /// Mirrors `CowMemory::map`. The overlay is checked for overlap before the
    /// base, and the two report different messages, so the order is observable.
    fn map(&mut self, first: usize, count: usize, perms: Permission) -> Outcome {
        let addr = page_addr(first);
        let end = addr + count as u64 * PS;

        if (first..first + count).any(|p| self.overlay[p].is_some()) {
            return Err(EmulatorError::InvalidArgument(format!(
                "Memory overlap at {:#x}-{:#x}",
                addr, end
            )));
        }
        if (first..first + count).any(|p| self.base[p].is_some()) {
            return Err(EmulatorError::InvalidArgument(format!(
                "Memory overlap with base at {:#x}-{:#x}",
                addr, end
            )));
        }
        for page in &mut self.overlay[first..first + count] {
            *page = Some(OverlayPage {
                perms,
                data: vec![0; PS as usize],
            });
        }
        Ok(None)
    }

    /// Mirrors `CowMemory::unmap`: overlay-only pages, or nothing.
    ///
    /// A base-backed page is refused rather than unmapped, because `CowMemory`
    /// has no way to edit its base and dropping the overlay copy would revert
    /// the page instead of removing it. The check runs over the whole range
    /// before anything is touched, and without copying base pages — a
    /// refused `unmap` must not leave pages copied into the overlay as a side
    /// effect. See
    /// `an_unmap_of_a_base_backed_page_is_refused_instead_of_silently_reverting_it`.
    ///
    /// The message is `CowMemory`'s `cow_unmap_refusal`, repeated here
    /// verbatim: the comparison is by string equality, so a change on either
    /// side that is not mirrored on the other fails this test rather than
    /// drifting.
    fn unmap(&mut self, first: usize, count: usize) -> Outcome {
        if let Some(p) = (first..first + count).find(|&p| self.base[p].is_some()) {
            let page_addr = page_addr(p);
            return Err(EmulatorError::InvalidArgument(format!(
                "Cannot unmap {page_addr:#x} from a CowMemory: the base still holds this page, \
                 and only the overlay can be edited. Dropping the overlay copy would leave the \
                 page mapped with the base's original bytes and silently discard the \
                 copy-on-write modifications. Use reset_to_base() to discard modifications."
            )));
        }
        if !(first..first + count).any(|p| self.overlay[p].is_some()) {
            return Err(EmulatorError::UnmappedMemory {
                address: page_addr(first),
                size: count * PS as usize,
                kind: AccessKind::Write,
            });
        }
        for page in &mut self.overlay[first..first + count] {
            *page = None;
        }
        Ok(None)
    }

    /// Protect is atomic: an unreadable base page refuses the whole edit.
    /// This four-page specification can use an independent deep copy rather
    /// than the production implementation's allocation and staging strategy.
    fn protect(&mut self, first: usize, count: usize, perms: Permission) -> Outcome {
        let mut next = self.clone();
        let mut mapped = false;
        for page in first..first + count {
            match next.copy_page(page) {
                Ok(()) => {
                    next.overlay[page].as_mut().expect("copied page").perms = perms;
                    mapped = true;
                }
                Err(EmulatorError::UnmappedMemory { .. }) => {}
                Err(error) => return Err(error),
            }
        }
        if !mapped {
            return Err(EmulatorError::UnmappedMemory {
                address: page_addr(first),
                size: count * PS as usize,
                kind: AccessKind::Write,
            });
        }
        *self = next;
        Ok(None)
    }
}

/// The reference model's copy of `restate_fault`, for the one caller that uses
/// it: keep the reported byte when it falls inside the access, replace it with
/// the first byte still wanted otherwise, and re-size against the access end.
fn restate_at(e: EmulatorError, from: u64, access_end: u64, kind: AccessKind) -> EmulatorError {
    let restate = |reported: u64| {
        let address = if (from..access_end).contains(&reported) {
            reported
        } else {
            from
        };
        (address, (access_end - address) as usize)
    };
    match e {
        EmulatorError::UnmappedMemory { address, .. } => {
            let (address, size) = restate(address);
            EmulatorError::UnmappedMemory {
                address,
                size,
                kind,
            }
        }
        EmulatorError::PermissionDenied { address, .. } => {
            let (address, size) = restate(address);
            EmulatorError::PermissionDenied {
                address,
                size,
                kind,
            }
        }
        other => other,
    }
}

// ---------------------------------------------------------------------------
// Comparing outcomes
// ---------------------------------------------------------------------------

/// Compare two outcomes on everything a consumer can observe: the bytes on
/// success, and the **kind, address and size** on failure.
fn agree(a: &Outcome, b: &Outcome) -> bool {
    match (a, b) {
        (Ok(x), Ok(y)) => x == y,
        (
            Err(EmulatorError::UnmappedMemory {
                address: a1,
                size: s1,
                kind: k1,
            }),
            Err(EmulatorError::UnmappedMemory {
                address: a2,
                size: s2,
                kind: k2,
            }),
        )
        | (
            Err(EmulatorError::PermissionDenied {
                address: a1,
                size: s1,
                kind: k1,
            }),
            Err(EmulatorError::PermissionDenied {
                address: a2,
                size: s2,
                kind: k2,
            }),
        ) => a1 == a2 && s1 == s2 && k1 == k2,
        (Err(EmulatorError::InvalidArgument(m1)), Err(EmulatorError::InvalidArgument(m2))) => {
            m1 == m2
        }
        _ => false,
    }
}

/// Render an outcome the way a counterexample wants to read it: hex addresses,
/// and bytes summarised rather than dumped, since a page read is 4096 of them.
fn describe(o: &Outcome) -> String {
    match o {
        Ok(None) => "ok".to_string(),
        Ok(Some(bytes)) if bytes.len() <= 16 => format!("ok {:02x?}", bytes),
        Ok(Some(bytes)) => format!("ok {} bytes {:02x?}..", bytes.len(), &bytes[..8]),
        Err(EmulatorError::UnmappedMemory {
            address,
            size,
            kind,
        }) => format!("unmapped {kind} @{address:#x} size {size:#x}"),
        Err(EmulatorError::PermissionDenied {
            address,
            size,
            kind,
        }) => format!("denied {kind} @{address:#x} size {size:#x}"),
        Err(other) => format!("{other:?}"),
    }
}

/// Where two byte runs first differ, for a message that names an offset instead
/// of printing two pages.
fn first_difference(a: &Outcome, b: &Outcome) -> String {
    if let (Ok(Some(x)), Ok(Some(y))) = (a, b)
        && let Some(i) = (0..x.len().min(y.len())).find(|&i| x[i] != y[i])
    {
        return format!(
            " (first differing byte at +{i:#x}: {:#04x} vs {:#04x})",
            x[i], y[i]
        );
    }
    String::new()
}

// ---------------------------------------------------------------------------
// The generated program
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy)]
enum Op {
    /// `map(page_addr(first), count * PS, perms)`
    Map {
        first: u8,
        count: u8,
        perms: Perms,
    },
    Unmap {
        first: u8,
        count: u8,
    },
    Protect {
        first: u8,
        count: u8,
        perms: Perms,
    },
    /// `read(ORIGIN + at, len)`
    Read {
        at: u16,
        len: u16,
    },
    /// `write(ORIGIN + at, [fill, fill+1, ..])`
    Write {
        at: u16,
        len: u16,
        fill: u8,
    },
}

/// The permission sets worth generating. `Write` and `None` are the interesting
/// ones and the reason the list is not just `R`/`RW`/`RWX`: a page that is
/// mapped and unreadable is the case the readability probe used to get wrong,
/// and it is unreachable if every generated page can be read.
#[derive(Clone, Copy)]
enum Perms {
    None,
    R,
    W,
    Rw,
    Rx,
    Rwx,
}

impl Perms {
    fn get(self) -> Permission {
        match self {
            Perms::None => Permission::NONE,
            Perms::R => Permission::READ,
            Perms::W => Permission::WRITE,
            Perms::Rw => Permission::READ | Permission::WRITE,
            Perms::Rx => Permission::READ | Permission::EXEC,
            Perms::Rwx => Permission::ALL,
        }
    }
}

/// `rwx`-style, because a counterexample containing `Some(None)` — a page that
/// is mapped, with no permissions — is a sentence nobody should have to parse
/// twice.
impl std::fmt::Debug for Perms {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let p = self.get();
        for (bit, set) in [
            (Permission::READ, "r"),
            (Permission::WRITE, "w"),
            (Permission::EXEC, "x"),
        ] {
            f.write_str(if p.contains(bit) { set } else { "-" })?;
        }
        Ok(())
    }
}

fn perms_strategy() -> impl Strategy<Value = Perms> {
    prop_oneof![
        Just(Perms::None),
        Just(Perms::R),
        Just(Perms::W),
        Just(Perms::Rw),
        Just(Perms::Rx),
        Just(Perms::Rwx),
    ]
}

/// A page range inside the space, biased to one page.
fn range_strategy() -> impl Strategy<Value = (u8, u8)> {
    (0u8..NPAGES as u8).prop_flat_map(|first| {
        let room = NPAGES as u8 - first;
        (Just(first), prop_oneof![3 => Just(1u8), 1 => 1u8..=room])
    })
}

/// An offset into the space, pulled towards page boundaries.
///
/// A uniform offset with a short length almost never straddles a page — the
/// odds are a few in a thousand — and straddling is where the address
/// convention actually gets tested, so the boundary-adjacent points are
/// generated on purpose rather than waited for.
fn offset_strategy() -> impl Strategy<Value = u16> {
    (
        0u16..NPAGES as u16,
        prop_oneof![
            2 => Just(0u16),
            2 => Just(PS as u16 - 1),
            1 => Just(1u16),
            1 => Just(PS as u16 - 2),
            1 => Just(PS as u16 / 2),
            2 => 0u16..PS as u16,
        ],
    )
        .prop_map(|(page, delta)| page * PS as u16 + delta)
}

/// A length, biased short, occasionally long enough to cross two boundaries.
fn len_strategy() -> impl Strategy<Value = u16> {
    prop_oneof![
        6 => 1u16..=8,
        2 => 1u16..=(PS as u16),
        1 => 1u16..=(2 * PS as u16),
    ]
}

fn op_strategy() -> impl Strategy<Value = Op> {
    prop_oneof![
        1 => (range_strategy(), perms_strategy())
            .prop_map(|((first, count), perms)| Op::Map { first, count, perms }),
        1 => range_strategy().prop_map(|(first, count)| Op::Unmap { first, count }),
        1 => (range_strategy(), perms_strategy())
            .prop_map(|((first, count), perms)| Op::Protect { first, count, perms }),
        // Reads and writes are what the mapping operations exist to affect, so
        // there are twice as many of them.
        2 => (offset_strategy(), len_strategy())
            .prop_map(|(at, len)| Op::Read { at, len: clamp_len(at, len) }),
        2 => (offset_strategy(), len_strategy(), 0x01u8..=0x70)
            .prop_map(|(at, len, fill)| Op::Write { at, len: clamp_len(at, len), fill }),
    ]
}

/// Keep an access inside the space. Every offset is `< SPACE`, so at least one
/// byte always remains and the length never reaches zero (which `map`'s
/// alignment assert would reject and `read` would treat as a no-op).
fn clamp_len(at: u16, len: u16) -> u16 {
    len.min(SPACE as u16 - at).max(1)
}

/// One step of a program over several clones of one `CowMemory` (task
/// COWSNAP). Indices are taken modulo the number of memories alive, so every
/// generated step is meaningful whatever came before it.
#[derive(Debug, Clone, Copy)]
enum SnapOp {
    /// Run `op` on memory `on`.
    On { on: u8, op: Op },
    /// Clone memory `from` and keep the clone, up to [`MAX_CLONES`] alive.
    Clone { from: u8 },
    /// Drop memory `which`, unless it is the last one — so a memory whose
    /// pages were shared becomes their only owner again, and writes in place.
    Drop { which: u8 },
    /// `reset_to_base` on memory `on`.
    Reset { on: u8 },
}

const MAX_CLONES: usize = 4;

fn snap_op_strategy() -> impl Strategy<Value = SnapOp> {
    prop_oneof![
        6 => (any::<u8>(), op_strategy()).prop_map(|(on, op)| SnapOp::On { on, op }),
        2 => any::<u8>().prop_map(|from| SnapOp::Clone { from }),
        1 => any::<u8>().prop_map(|which| SnapOp::Drop { which }),
        1 => any::<u8>().prop_map(|on| SnapOp::Reset { on }),
    ]
}

/// Drive a program over clones: every memory is paired with its own
/// deep-copied model, every step's result is compared, and after every step
/// **every** memory alive is re-probed against its model — so a write that
/// leaks into another clone is caught at the step that made it, in the clone
/// it leaked into.
fn compare_clones(
    mem: SharedCow,
    model: Model,
    ops: &[SnapOp],
    reach: &AtomicU64,
) -> Result<(), TestCaseError> {
    let mut alive: Vec<(SharedCow, Model)> = vec![(mem, model)];
    for (i, &step) in ops.iter().enumerate() {
        let n = alive.len();
        match step {
            SnapOp::On { on, op } => {
                let acting = on as usize % n;
                // The reach: a write or protect that succeeds on a page the
                // acting memory's overlay holds while another live memory's
                // overlay holds it too — the step that must copy a shared
                // page rather than edit it, asked before the step runs.
                let pages = match op {
                    Op::Write { at, len, .. } => {
                        let first = page_index(ORIGIN + at as u64);
                        Some(first..=page_index(ORIGIN + at as u64 + len as u64 - 1))
                    }
                    Op::Protect { first, count, .. } => {
                        Some(first as usize..=first as usize + count as usize - 1)
                    }
                    _ => None,
                };
                let shared_overlay_page = pages.is_some_and(|mut pages| {
                    pages.any(|page| {
                        alive[acting].1.overlay[page].is_some()
                            && alive
                                .iter()
                                .enumerate()
                                .any(|(k, (_, other))| k != acting && other.overlay[page].is_some())
                    })
                });
                let (mem, model) = &mut alive[acting];
                let real = apply(mem, op);
                let want = apply_model(model, op);
                if shared_overlay_page && real.is_ok() {
                    reach.fetch_add(1, Relaxed);
                }
                prop_assert!(
                    agree(&real, &want),
                    "step {i} {step:?}: got {}, model says {}{}",
                    describe(&real),
                    describe(&want),
                    first_difference(&real, &want),
                );
            }
            SnapOp::Clone { from } => {
                if n < MAX_CLONES {
                    let (mem, model) = &alive[from as usize % n];
                    let pair = (mem.clone(), model.clone());
                    alive.push(pair);
                }
            }
            SnapOp::Drop { which } => {
                if n > 1 {
                    alive.remove(which as usize % n);
                }
            }
            SnapOp::Reset { on } => {
                let (mem, model) = &mut alive[on as usize % n];
                mem.reset_to_base();
                model.reset();
            }
        }
        for (k, (mem, model)) in alive.iter().enumerate() {
            if let Err(why) = probe(mem, model) {
                prop_assert!(false, "after step {i} {step:?}, memory {k}: {why}");
            }
        }
    }
    Ok(())
}

fn base_strategy() -> impl Strategy<Value = [Option<Perms>; NPAGES]> {
    proptest::array::uniform(prop_oneof![
        3 => perms_strategy().prop_map(Some),
        1 => Just(None),
    ])
}

/// Build the base: map each page the layout asks for, fill it through
/// `write_code` (which bypasses the permission checks, so an unwritable or
/// unreadable page still gets its content), and leave the rest unmapped.
fn build_base(layout: &[Option<Perms>; NPAGES]) -> OwnedMemory<PS> {
    let mut base = OwnedMemory::<PS>::new();
    for (i, slot) in layout.iter().enumerate() {
        let Some(perms) = slot else { continue };
        let addr = page_addr(i);
        base.map(addr, PS as usize, perms.get())
            .expect("pages are distinct and page-aligned");
        let fill: Vec<u8> = (addr..addr + PS).map(base_byte).collect();
        base.write_code(addr, &fill)
            .expect("just mapped, and write_code ignores permissions");
    }
    base
}

/// Run one operation against a real memory.
fn apply<M: MemoryTrait<PS>>(mem: &mut M, op: Op) -> Outcome {
    match op {
        Op::Map {
            first,
            count,
            perms,
        } => mem
            .map(
                page_addr(first as usize),
                count as usize * PS as usize,
                perms.get(),
            )
            .map(|()| None),
        Op::Unmap { first, count } => mem
            .unmap(page_addr(first as usize), count as usize * PS as usize)
            .map(|()| None),
        Op::Protect {
            first,
            count,
            perms,
        } => mem
            .protect(
                page_addr(first as usize),
                count as usize * PS as usize,
                perms.get(),
            )
            .map(|()| None),
        Op::Read { at, len } => {
            let mut buf = vec![0u8; len as usize];
            mem.read(ORIGIN + at as u64, &mut buf).map(|()| Some(buf))
        }
        Op::Write { at, len, fill } => {
            let data: Vec<u8> = (0..len).map(|i| fill.wrapping_add(i as u8) | 1).collect();
            mem.write(ORIGIN + at as u64, &data).map(|()| None)
        }
    }
}

/// Run one operation against the reference model.
fn apply_model(model: &mut Model, op: Op) -> Outcome {
    match op {
        Op::Map {
            first,
            count,
            perms,
        } => model.map(first as usize, count as usize, perms.get()),
        Op::Unmap { first, count } => model.unmap(first as usize, count as usize),
        Op::Protect {
            first,
            count,
            perms,
        } => model.protect(first as usize, count as usize, perms.get()),
        Op::Read { at, len } => model.read(ORIGIN + at as u64, len as u64),
        Op::Write { at, len, fill } => {
            let data: Vec<u8> = (0..len).map(|i| fill.wrapping_add(i as u8) | 1).collect();
            model.write(ORIGIN + at as u64, &data)
        }
    }
}

/// Re-probe the whole space: presence, permissions and contents of every page.
///
/// `is_mapped` is probed separately from `permissions` on purpose. It answers
/// *presence*, and the bug it exists to prevent is answering it with a read: a
/// page that is mapped without `READ` is present, and a caller that decides
/// otherwise maps over a live region.
fn probe<M: MemoryTrait<PS>>(mem: &M, model: &Model) -> Result<(), String> {
    for page in 0..NPAGES {
        let addr = page_addr(page);

        if mem.is_mapped(addr) != model.is_mapped(page) {
            return Err(format!(
                "is_mapped({addr:#x}): {} vs model {}",
                mem.is_mapped(addr),
                model.is_mapped(page)
            ));
        }

        let real = mem.permissions(addr).map(|p| p.bits());
        let want = model.permissions(page).map(|p| p.bits());
        match (&real, &want) {
            (Ok(a), Ok(b)) if a == b => {}
            (
                Err(EmulatorError::UnmappedMemory { .. }),
                Err(EmulatorError::UnmappedMemory { .. }),
            ) => {}
            _ => {
                return Err(format!(
                    "permissions({addr:#x}): {real:?} vs model {want:?}"
                ));
            }
        }

        fetch_windows(mem, model, page)?;

        let mut buf = vec![0u8; PS as usize];
        let real = mem.read(addr, &mut buf).map(|()| Some(buf));
        let want = model.read(addr, PS);
        if !agree(&real, &want) {
            return Err(format!(
                "read({addr:#x}, {PS:#x}): {} vs model {}{}",
                describe(&real),
                describe(&want),
                first_difference(&real, &want),
            ));
        }
    }
    Ok(())
}

/// The fetch window (`try_read_execute_window`, tasks B1 and B1b) against the
/// model, near both edges of `page`: a window that fires holds only bytes the
/// model says may be read and run, and they are the bytes `read` gives; a
/// window inside one page that may be read and run fires, since one page is
/// always one region of one source. A window across pages may decline either
/// way: declining only sends the engine to the slow fetch.
fn fetch_windows<M: MemoryTrait<PS>>(mem: &M, model: &Model, page: usize) -> Result<(), String> {
    let runnable = Permission::READ | Permission::EXEC;
    let start = page_addr(page);
    for offset in [0, 1, PS / 2, PS - 16, PS - 8, PS - 1] {
        for len in [1u64, 2, 8, 15, 16] {
            let at = start + offset;
            let last = at + len - 1;
            if page_index(last) >= NPAGES {
                continue;
            }
            let mut window = vec![0xEEu8; len as usize];
            let fired = mem.try_read_execute_window(at, &mut window);
            let all_runnable = (page_index(at)..=page_index(last))
                .all(|p| model.permissions(p).is_ok_and(|r| r.contains(runnable)));
            if fired {
                if !all_runnable {
                    return Err(format!(
                        "try_read_execute_window({at:#x}, {len}) fired over a byte the model may not read and run"
                    ));
                }
                let want = model.read(at, len);
                if !agree(&Ok(Some(window.clone())), &want) {
                    return Err(format!(
                        "try_read_execute_window({at:#x}, {len}) gave {window:02x?}, read gives {}",
                        describe(&want)
                    ));
                }
            } else if all_runnable && page_index(at) == page_index(last) {
                return Err(format!(
                    "try_read_execute_window({at:#x}, {len}) declined inside one page the model may read and run"
                ));
            }
        }
    }
    Ok(())
}

/// Drive one generated program against a real memory and the reference model,
/// comparing after every step.
fn compare<M: MemoryTrait<PS>>(
    mem: &mut M,
    model: &mut Model,
    ops: &[Op],
) -> Result<(), TestCaseError> {
    for (i, &op) in ops.iter().enumerate() {
        let real = apply(mem, op);
        let want = apply_model(model, op);
        prop_assert!(
            agree(&real, &want),
            "op {i} {op:?}: got {}, model says {}{}",
            describe(&real),
            describe(&want),
            first_difference(&real, &want),
        );
        if let Err(why) = probe(mem, model) {
            prop_assert!(false, "after op {i} {op:?}: {why}");
        }
    }
    Ok(())
}

/// 1024 cases over sequences of at most six operations: about 1.1s for the
/// whole file in a debug build, which is what a pre-push gate can afford.
///
/// Short sequences on purpose. A counterexample that shrinks to forty
/// operations is a puzzle; the two below shrink to one operation over one page,
/// which is a bug report. Both numbers are one-line changes when this needs to
/// be run harder — it has been run at 40000 cases over sequences of up to
/// fourteen operations, in release, with no divergence, so the gate's job is to
/// catch a regression rather than to keep searching.
///
/// `failure_persistence: None` keeps a failing run from writing a
/// `proptest-regressions/` file into the tree. The seed is printed on failure
/// either way, and a gate that edits the working tree when it fails is worse
/// than one that does not.
fn config() -> ProptestConfig {
    ProptestConfig {
        cases: 1024,
        failure_persistence: None,
        ..ProptestConfig::default()
    }
}

proptest! {
    #![proptest_config(config())]

    /// The whole point: a `CowMemory` over a real `OwnedMemory` base, driven
    /// through random mapping and access sequences, agreeing with the model on
    /// every result and on the whole address space after every step.
    #[test]
    fn cow_over_owned_agrees_with_the_reference_model(
        layout in base_strategy(),
        ops in prop::collection::vec(op_strategy(), 1..=6),
    ) {
        let mut mem = Cow::new(build_base(&layout));
        let mut model = Model::new(std::array::from_fn(|i| layout[i].map(Perms::get)));
        compare(&mut mem, &mut model, &ops)?;
    }

    /// The same model with an empty base describes a bare `OwnedMemory`, so the
    /// two implementations are checked against one specification rather than
    /// two. Where they genuinely differ — `CowMemory`'s page copies, its
    /// base-overlap check, its base fallback on read — the difference is driven
    /// by the base being non-empty, and an empty base makes it vanish.
    #[test]
    fn owned_alone_agrees_with_the_same_model(
        ops in prop::collection::vec(op_strategy(), 1..=6),
    ) {
        let mut mem = OwnedMemory::<PS>::new();
        let mut model = Model::new([const { None }; NPAGES]);
        compare(&mut mem, &mut model, &ops)?;
    }

    /// Presence is not readability.
    ///
    /// `is_mapped` must answer for every page the base holds, whatever its
    /// permissions, and a read probe cannot: it fails identically for "nothing
    /// here" and "here, but not readable". This is the narrow statement of the
    /// bug the other two properties catch in passing, kept separate so a
    /// regression names itself.
    #[test]
    fn is_mapped_answers_presence_whatever_the_permissions(
        layout in base_strategy(),
    ) {
        let mem = Cow::new(build_base(&layout));
        for (page, slot) in layout.iter().enumerate() {
            let addr = page_addr(page);
            prop_assert_eq!(
                mem.is_mapped(addr),
                slot.is_some(),
                "is_mapped({:#x}) with base {:?}",
                addr,
                slot
            );
            if slot.is_some() {
                // Every page in the space is either present or absent; a page
                // present but unreadable must not be reported as absent just
                // because reading it fails.
                let mut byte = [0u8; 1];
                let readable = mem.read(addr, &mut byte).is_ok();
                prop_assert!(
                    mem.is_mapped(addr),
                    "page {:#x} is mapped but is_mapped said no (readable: {})",
                    addr,
                    readable
                );
            }
        }
    }
}

/// How many successful writes or protects, over one run of
/// [`clones_are_independent_and_each_agrees_with_its_own_model`], acted on a
/// page that the acting memory's overlay held while another live memory's
/// overlay held it too. The seed is random per run, so this is a floor under
/// the least any run was seen to reach, not an identity.
///
/// measured: 2026-09-24 (task COWSNAP fix round 1), 30 runs of 1,024 cases,
/// debug build: 21..46 per run, median 31. The floor is 10, under half the
/// least run, because a floor at the observed minimum would fail on some
/// future random seed with nothing wrong. What it catches is the generator
/// no longer reaching the path at all: with clones taken out of the
/// generator (`SnapOp::Clone` weighted 0) the tally is 0.
const SHARED_OVERLAY_STEP_FLOOR: u64 = 10;

/// Clones are independent copies (task COWSNAP). `CowMemory`'s clone
/// shares its overlay's pages and copies one only when a clone writes it,
/// which is invisible by contract: random interleavings of accesses,
/// mapping operations, resets, clones and drops across up to four clones
/// must leave each one answering exactly as its own deep-copied model does,
/// on every result and on the whole address space after every step.
///
/// Run through [`TestRunner`] rather than `proptest!` so the reach can be
/// asserted after the last case: a property whose generator stopped producing
/// the one step that matters — a write to a page another clone shares — would
/// otherwise pass on nothing ([`SHARED_OVERLAY_STEP_FLOOR`]).
#[test]
fn clones_are_independent_and_each_agrees_with_its_own_model() {
    let reach = AtomicU64::new(0);
    let strategy = (
        base_strategy(),
        prop::collection::vec(snap_op_strategy(), 1..=12),
    );
    let mut runner = TestRunner::new(config());
    let outcome = runner.run(&strategy, |(layout, ops)| {
        let mem = SharedCow::new(std::sync::Arc::new(build_base(&layout)));
        let model = Model::new(std::array::from_fn(|i| layout[i].map(Perms::get)));
        compare_clones(mem, model, &ops, &reach)
    });
    if let Err(failure) = outcome {
        panic!("{failure}");
    }
    let reached = reach.load(Relaxed);
    println!(
        "clone property: {reached} successful writes or protects on a page another live clone's overlay also held, over {} cases (floor {SHARED_OVERLAY_STEP_FLOOR})",
        config().cases
    );
    assert!(
        reached >= SHARED_OVERLAY_STEP_FLOOR,
        "only {reached} steps wrote or protected a page another live clone's overlay also held; the floor is {SHARED_OVERLAY_STEP_FLOOR}. The generator has stopped reaching the copy-on-write path this property exists for"
    );
}

#[test]
fn refused_protect_keeps_the_readable_prefix_in_the_base() {
    // Reads cannot distinguish an unnecessary copy from its original base page.
    let layout = [Some(Perms::Rw), Some(Perms::W), None, None];
    let mut mem = Cow::new(build_base(&layout));
    let mut model = Model::new(layout.map(|p| p.map(Perms::get)));
    let denied = Op::Protect {
        first: 0,
        count: 2,
        perms: Perms::None,
    };
    let overlap = Op::Map {
        first: 0,
        count: 1,
        perms: Perms::None,
    };

    let want = Err(EmulatorError::PermissionDenied {
        address: page_addr(1),
        size: PS as usize,
        kind: AccessKind::Read,
    });
    assert!(agree(&apply(&mut mem, denied), &want));
    assert!(agree(&apply_model(&mut model, denied), &want));
    assert_eq!(
        mem.overlay_regions().count(),
        0,
        "guest refusal retained a prefix"
    );
    assert!(
        model.overlay.iter().all(Option::is_none),
        "model retained a prefix"
    );
    compare(&mut mem, &mut model, &[overlap]).unwrap();

    // A later successful edit of that same prefix belongs in the overlay.
    let retry = Op::Protect {
        first: 0,
        count: 1,
        perms: Perms::R,
    };
    compare(&mut mem, &mut model, &[retry, overlap]).unwrap();
    assert_eq!(mem.overlay_regions().count(), 1);
    assert!(model.overlay[0].is_some());
}

/// A `CowMemory` cannot unmap what its base holds, so it refuses — it does not
/// quietly revert the page to the base's bytes.
///
/// This pins the sharp edge the property tests above kept walking into, written
/// down so the next reader meets it here rather than in a shrunk
/// counterexample. `unmap` can only edit the overlay, and dropping the overlay
/// copy of a base-backed page would leave the page *still mapped*, reading as
/// the base's original bytes, with every copy-on-write modification silently
/// gone — and `map` would then refuse to put it back, overlapping the base. A
/// removal that is really a discard is the confidently-wrong answer this whole
/// type is being cleaned of, so the discard has to be asked for by name:
/// `reset_to_base()`.
#[test]
fn an_unmap_of_a_base_backed_page_is_refused_instead_of_silently_reverting_it() {
    let mut base = OwnedMemory::<PS>::new();
    base.map(ORIGIN, PS as usize, Permission::READ | Permission::WRITE)
        .unwrap();
    base.write_code(ORIGIN, &[0xaa; 4]).unwrap();

    let mut mem = Cow::new(base);
    mem.write(ORIGIN, &[0x11; 4]).unwrap();

    let mut buf = [0u8; 4];
    mem.read(ORIGIN, &mut buf).unwrap();
    assert_eq!(buf, [0x11; 4], "the copy-on-write modification is visible");

    let err = mem
        .unmap(ORIGIN, PS as usize)
        .expect_err("a base-backed page cannot be unmapped, and must say so");
    assert!(
        matches!(&err, EmulatorError::InvalidArgument(m)
                 if m.contains("the base still holds this page")
                    && m.contains("reset_to_base()")),
        "the refusal must name the limitation and the alternative: {err:?}"
    );

    // The refusal changed nothing at all — in particular the modification is
    // still there, which is the whole point of refusing.
    assert!(mem.is_mapped(ORIGIN));
    mem.read(ORIGIN, &mut buf).unwrap();
    assert_eq!(buf, [0x11; 4], "a refusal must not discard anything");

    // Discarding it is available, but only by asking for that.
    mem.reset_to_base();
    mem.read(ORIGIN, &mut buf).unwrap();
    assert_eq!(buf, [0xaa; 4], "reset_to_base() is the deliberate discard");
}

/// The other half of the ruling: a page that exists *only* in the overlay is
/// unmapped for real, hole and all.
#[test]
fn an_unmap_of_an_overlay_only_page_still_removes_it() {
    let mut base = OwnedMemory::<PS>::new();
    base.map(ORIGIN, PS as usize, Permission::READ | Permission::WRITE)
        .unwrap();

    let mut mem = Cow::new(base);
    let elsewhere = ORIGIN + 4 * PS;
    mem.map(elsewhere, PS as usize, Permission::ALL).unwrap();
    mem.write(elsewhere, &[0x11; 4]).unwrap();

    mem.unmap(elsewhere, PS as usize)
        .expect("nothing in the base covers this page");

    assert!(!mem.is_mapped(elsewhere), "the page is really gone");
    let mut buf = [0u8; 4];
    assert!(matches!(
        mem.read(elsewhere, &mut buf),
        Err(EmulatorError::UnmappedMemory { .. })
    ));

    // And with no base underneath it, the address can be mapped again.
    mem.map(elsewhere, PS as usize, Permission::ALL)
        .expect("the hole is a real hole");
}

/// A `map()` whose range runs off the top of the address space is refused, and
/// the three operations that compute the same sum are refused with it.
///
/// **This was a panic — `attempt to add with overflow` at the `let end = addr +
/// size as u64` in `OwnedMemory::map`** — found by task 108 while it was
/// looking for something else and reported rather than fixed. It is host API
/// and not guest input, so it is not the panic-on-decoded-input class
/// `CLAUDE.md` forbids; it is still a panic on an argument the trait can
/// perfectly well decline, and in a release build it was worse than a panic,
/// because the sum wrapped and produced a region whose end sits below its
/// start.
///
/// Both backings and all three operations, because they all made the same
/// addition and a fix to one of them is not a fix.
///
/// **The boundary is where it was before, only quieter.** A range whose
/// exclusive end is exactly `u64::MAX + 1` — the last page, mapped on its own —
/// is refused too, because this module is written in terms of that end and a
/// `u64` cannot hold it. That is the same answer the old code gave; the
/// difference is that it gave it by panicking. The page below it maps fine,
/// which is what says the refusal is about the arithmetic and not about the
/// neighbourhood.
#[test]
fn a_range_that_runs_off_the_top_of_the_address_space_is_an_error_and_not_a_panic() {
    let last_page = u64::MAX - PS + 1;
    let one_page = PS as usize;
    let two_pages = 2 * PS as usize;

    let mut owned = OwnedMemory::<PS>::new();
    let mut cow = Cow::new(OwnedMemory::<PS>::new());
    let refused = [
        (
            "OwnedMemory::map",
            owned.map(last_page, two_pages, Permission::ALL),
        ),
        ("OwnedMemory::unmap", owned.unmap(last_page, two_pages)),
        (
            "OwnedMemory::protect",
            owned.protect(last_page, two_pages, Permission::READ),
        ),
        (
            "OwnedMemory::map, last page",
            owned.map(last_page, one_page, Permission::ALL),
        ),
        (
            "CowMemory::map",
            cow.map(last_page, two_pages, Permission::ALL),
        ),
        ("CowMemory::unmap", cow.unmap(last_page, two_pages)),
        (
            "CowMemory::protect",
            cow.protect(last_page, two_pages, Permission::READ),
        ),
        (
            "CowMemory::map, last page",
            cow.map(last_page, one_page, Permission::ALL),
        ),
    ];
    for (what, result) in refused {
        match result {
            Err(EmulatorError::InvalidArgument(why)) => assert!(
                why.contains("address space"),
                "{what} must say what it refused, and it said: {why}"
            ),
            other => panic!("{what} must refuse the range, and it answered {other:?}"),
        }
    }

    // The page below the last one has a representable end and is served, which
    // is what says the refusal is about the arithmetic rather than about being
    // near the top of the space.
    let mut owned = OwnedMemory::<PS>::new();
    owned
        .map(last_page - PS, one_page, Permission::ALL)
        .expect("a range whose end fits in a u64 is an ordinary mapping");
    assert!(owned.is_mapped(last_page - PS));
}

/// `OwnedMemory` keeps a one-slot hint — the *key* of the region the last
/// lookup hit — and nothing clears it on mutation. What makes that sound is
/// that the key is re-fetched from the live map and `contains`-checked on
/// every use, so a stale hint can only ever be *slow*, never *wrong*. Each
/// arm below primes the hint, performs one mutation of the map, and asks for
/// the same address again: after `unmap` the answer is `None`; after
/// `protect` it is the new permissions; after a `protect` that splits the
/// region both halves answer for themselves; after `unmap` then `map` at the
/// same start it is the new region's permissions; and a miss is never cached,
/// so a later `map` of that page is found. Those arms go through
/// `find_region`; the write arms at the end go through `find_region_mut`,
/// the hint path every guest write takes, with the same split and unmap.
/// Removing the `contains` recheck on either hint path turns its split arm
/// red.
#[test]
fn a_stale_region_hint_never_answers_wrong() {
    // unmap: the hinted region is gone.
    let mut m = OwnedMemory::<PS>::new();
    m.map(0x1000, 0x2000, Permission::READ | Permission::WRITE)
        .unwrap();
    assert!(m.find_region(0x1800).is_some());
    m.unmap(0x1000, 0x2000).unwrap();
    assert!(
        m.find_region(0x1800).is_none(),
        "a hint to an unmapped region must answer None"
    );

    // protect: the hinted region's permissions changed.
    let mut m = OwnedMemory::<PS>::new();
    m.map(0x1000, 0x2000, Permission::READ | Permission::WRITE)
        .unwrap();
    assert!(m.find_region(0x1800).is_some());
    m.protect(0x1000, 0x2000, Permission::READ).unwrap();
    assert_eq!(
        m.permissions(0x1800).unwrap().bits(),
        Permission::READ.bits(),
        "protect must be visible past the hint"
    );

    // split: a protect over half the region splits it; the hinted start no
    // longer covers the address.
    let mut m = OwnedMemory::<PS>::new();
    m.map(0x1000, 0x2000, Permission::READ | Permission::WRITE)
        .unwrap();
    assert!(m.find_region(0x2800).is_some());
    m.protect(0x2000, 0x1000, Permission::READ).unwrap();
    assert_eq!(
        m.permissions(0x2800).unwrap().bits(),
        Permission::READ.bits()
    );
    assert_eq!(
        m.permissions(0x1800).unwrap().bits(),
        (Permission::READ | Permission::WRITE).bits()
    );

    // map after unmap: a new region at the same start with different perms.
    let mut m = OwnedMemory::<PS>::new();
    m.map(0x1000, 0x1000, Permission::READ).unwrap();
    assert!(m.find_region(0x1000).is_some());
    m.unmap(0x1000, 0x1000).unwrap();
    m.map(0x1000, 0x1000, Permission::READ | Permission::EXEC)
        .unwrap();
    assert_eq!(
        m.permissions(0x1000).unwrap().bits(),
        (Permission::READ | Permission::EXEC).bits()
    );

    // A miss must not be cached: mapping the page after a miss makes it hit.
    let mut m = OwnedMemory::<PS>::new();
    assert!(m.find_region(0x5000).is_none());
    m.map(0x5000, 0x1000, Permission::READ).unwrap();
    assert!(
        m.find_region(0x5000).is_some(),
        "a cached miss would hide a later map"
    );

    // Everything above goes through `find_region`. A guest *write* goes
    // through `find_region_mut` — a separate hint path with its own recheck
    // — via the trait's default `write` and `write_code`, so each of those
    // gets its own split arm: prime the hint with a write at 0x2800 (key
    // 0x1000), split the region at 0x2000, and the next write at 0x2800 must
    // see the READ-only upper half, not the RW region the hint still names.
    // (The Cow unmap arm below is the one write arm that does *not* reach
    // `find_region_mut`: `CowMemory::write` faults in `copy_page` first.)
    let mut m = OwnedMemory::<PS>::new();
    m.map(0x1000, 0x2000, Permission::READ | Permission::WRITE)
        .unwrap();
    m.write(0x2800, &[1]).unwrap();
    m.protect(0x2000, 0x1000, Permission::READ).unwrap();
    assert!(
        matches!(
            m.write(0x2800, &[1]),
            Err(EmulatorError::PermissionDenied { .. })
        ),
        "a write through a stale hint must see the split's new permissions"
    );
    m.write(0x1800, &[1])
        .expect("the RW lower half is still writable through the hint path");

    // `write_code` skips the permission check, so its arm checks *where* the
    // bytes land instead: a stale hint would offset into the wrong region.
    let mut m = OwnedMemory::<PS>::new();
    m.map(0x1000, 0x2000, Permission::READ | Permission::WRITE)
        .unwrap();
    m.write_code(0x2800, &[1]).unwrap();
    m.protect(0x2000, 0x1000, Permission::READ).unwrap();
    m.write_code(0x2800, &[0x77])
        .expect("write_code ignores permissions; it must still find the live region");
    let mut byte = [0u8; 1];
    m.read(0x2800, &mut byte).unwrap();
    assert_eq!(
        byte,
        [0x77],
        "write_code through a stale hint must land in the live region"
    );

    // unmap, through a write: a primed hint whose key is gone must fault.
    let mut m = OwnedMemory::<PS>::new();
    m.map(0x1000, 0x2000, Permission::READ | Permission::WRITE)
        .unwrap();
    m.write(0x1800, &[1]).unwrap();
    m.unmap(0x1000, 0x2000).unwrap();
    assert!(
        matches!(
            m.write(0x1800, &[1]),
            Err(EmulatorError::UnmappedMemory { .. })
        ),
        "a write through a hint to an unmapped region must fault"
    );
}

/// The same arms over `CowMemory`'s overlay hint, plus those of its own.
/// `find_region` on a `CowMemory` only ever answers from the overlay (see its
/// doc comment), so the five `find_region` arms prime and check the hint
/// through overlay-only addresses with the base deliberately empty, so `map`
/// is never refused as overlapping it. The extra arms are the overlay
/// mutations `OwnedMemory` has no counterpart for: `copy_page` bringing a
/// base page in on `write` (a base-only `read` copies nothing; the write
/// must then be found), and `reset_to_base` clearing the whole overlay
/// under a hint. The write arms at the end cover `find_region_mut` through
/// both of `CowMemory`'s write paths, `write` and `write_code`.
#[test]
fn a_stale_overlay_region_hint_never_answers_wrong() {
    // unmap: the hinted overlay region is gone.
    let mut m = Cow::new(OwnedMemory::<PS>::new());
    m.map(0x1000, 0x2000, Permission::READ | Permission::WRITE)
        .unwrap();
    assert!(m.find_region(0x1800).is_some());
    m.unmap(0x1000, 0x2000).unwrap();
    assert!(
        m.find_region(0x1800).is_none(),
        "a hint to an unmapped region must answer None"
    );

    // protect: the hinted region's permissions changed.
    let mut m = Cow::new(OwnedMemory::<PS>::new());
    m.map(0x1000, 0x2000, Permission::READ | Permission::WRITE)
        .unwrap();
    assert!(m.find_region(0x1800).is_some());
    m.protect(0x1000, 0x2000, Permission::READ).unwrap();
    assert_eq!(
        m.permissions(0x1800).unwrap().bits(),
        Permission::READ.bits(),
        "protect must be visible past the hint"
    );

    // split: a protect over half the region splits it; the hinted start no
    // longer covers the address.
    let mut m = Cow::new(OwnedMemory::<PS>::new());
    m.map(0x1000, 0x2000, Permission::READ | Permission::WRITE)
        .unwrap();
    assert!(m.find_region(0x2800).is_some());
    m.protect(0x2000, 0x1000, Permission::READ).unwrap();
    assert_eq!(
        m.permissions(0x2800).unwrap().bits(),
        Permission::READ.bits()
    );
    assert_eq!(
        m.permissions(0x1800).unwrap().bits(),
        (Permission::READ | Permission::WRITE).bits()
    );

    // map after unmap: a new region at the same start with different perms.
    let mut m = Cow::new(OwnedMemory::<PS>::new());
    m.map(0x1000, 0x1000, Permission::READ).unwrap();
    assert!(m.find_region(0x1000).is_some());
    m.unmap(0x1000, 0x1000).unwrap();
    m.map(0x1000, 0x1000, Permission::READ | Permission::EXEC)
        .unwrap();
    assert_eq!(
        m.permissions(0x1000).unwrap().bits(),
        (Permission::READ | Permission::EXEC).bits()
    );

    // A miss must not be cached: mapping the page after a miss makes it hit.
    let mut m = Cow::new(OwnedMemory::<PS>::new());
    assert!(m.find_region(0x5000).is_none());
    m.map(0x5000, 0x1000, Permission::READ).unwrap();
    assert!(
        m.find_region(0x5000).is_some(),
        "a cached miss would hide a later map"
    );

    // write: copy_page creates a fresh overlay page over a base-backed
    // address. Priming through a *read* first (as the brief
    // describes) rather than `find_region` directly, since `read` is the
    // ordinary way a guest access populates the overlay and then re-asks for
    // the same byte.
    let mut base = OwnedMemory::<PS>::new();
    base.map(ORIGIN, PS as usize, Permission::READ | Permission::WRITE)
        .unwrap();
    let mut m = Cow::new(base);
    let mut buf = [0u8; 1];
    m.read(ORIGIN, &mut buf).unwrap(); // served by the base; nothing in the overlay yet
    assert!(
        m.find_region(ORIGIN).is_none(),
        "a read served by the base must copy nothing into the overlay"
    );
    m.write(ORIGIN, &[0x11]).unwrap(); // copy_page brings the page into the overlay
    assert!(
        m.find_region(ORIGIN).is_some(),
        "write must have brought the page into the overlay"
    );

    // reset_to_base: the whole overlay, and the hint pointing into it, is
    // gone.
    m.reset_to_base();
    assert!(
        m.find_region(ORIGIN).is_none(),
        "a hint into a cleared overlay must answer None"
    );

    // The `find_region_mut` hint path, through `CowMemory`'s own `write`
    // (the page is already in the overlay, so `copy_page` is skipped and
    // `find_region_mut` is the next call). The region is a two-page overlay
    // region from `map`, because that is the only overlay shape a split can
    // *shrink*: a `copy_page` page is exactly one page and a page-aligned
    // `protect` can only re-key it whole, so only this shape reaches the
    // recheck. Prime at 0x2800 (key 0x1000), split at 0x2000, and the next
    // write must see the READ-only upper half.
    let mut m = Cow::new(OwnedMemory::<PS>::new());
    m.map(0x1000, 0x2000, Permission::READ | Permission::WRITE)
        .unwrap();
    m.write(0x2800, &[1]).unwrap();
    m.protect(0x2000, 0x1000, Permission::READ).unwrap();
    assert!(
        matches!(
            m.write(0x2800, &[1]),
            Err(EmulatorError::PermissionDenied { .. })
        ),
        "a write through a stale overlay hint must see the split's new permissions"
    );
    m.write(0x1800, &[1])
        .expect("the RW lower half is still writable through the hint path");

    // The same through `CowMemory::write_code`, the other overlay write path
    // that calls `find_region_mut`. It skips the permission check, so the
    // arm checks where the bytes land.
    let mut m = Cow::new(OwnedMemory::<PS>::new());
    m.map(0x1000, 0x2000, Permission::READ | Permission::WRITE)
        .unwrap();
    m.write_code(0x2800, &[1]).unwrap();
    m.protect(0x2000, 0x1000, Permission::READ).unwrap();
    m.write_code(0x2800, &[0x77])
        .expect("write_code ignores permissions; it must still find the live region");
    let mut byte = [0u8; 1];
    m.read(0x2800, &mut byte).unwrap();
    assert_eq!(
        byte,
        [0x77],
        "write_code through a stale hint must land in the live region"
    );

    // unmap, through a write: overlay-only, since `unmap` refuses a
    // base-backed page. This arm does not reach `find_region_mut` at all:
    // `CowMemory::write` finds no overlay region over the page and calls
    // `copy_page`, whose `is_mapped` probe of the empty base raises the
    // fault before `find_region_mut` would run. What it pins is the fault
    // itself: a region `unmap` removed stays gone to a write, and the hint
    // that still keys 0x1000 (nothing invalidates it) has no say, because
    // the overlay walk that decides whether to copy does not consult it.
    let mut m = Cow::new(OwnedMemory::<PS>::new());
    m.map(0x1000, 0x2000, Permission::READ | Permission::WRITE)
        .unwrap();
    m.write(0x1800, &[1]).unwrap();
    m.unmap(0x1000, 0x2000).unwrap();
    assert!(
        matches!(
            m.write(0x1800, &[1]),
            Err(EmulatorError::UnmappedMemory { .. })
        ),
        "a write to an unmapped overlay region must fault in copy_page, whatever the hint names"
    );

    // And a `copy_page`-fed page: the write brings page 0x2000 in from the
    // base and primes key 0x2000; `protect` re-keys that page whole, at the
    // same key, so the write at 0x2800 hits the hint and never reaches the
    // recheck — what that write pins is the live re-fetch: the hint must
    // answer with the page's permissions *now*, which a design that cached
    // the region's permissions would get wrong. The closing write at 0x1800
    // is the one that reaches the recheck: the hint still keys 0x2000, whose
    // region fails `contains(0x1800)`, so the walk runs, copies page 0x1000
    // in fresh and finds it RW. Without the recheck the READ page at 0x2000
    // would answer for 0x1800, and that `.expect` is the red which surfaces
    // at this test's own line.
    let mut base = OwnedMemory::<PS>::new();
    base.map(0x1000, 0x2000, Permission::READ | Permission::WRITE)
        .unwrap();
    let mut m = Cow::new(base);
    m.write(0x2800, &[1]).unwrap();
    m.protect(0x2000, 0x1000, Permission::READ).unwrap();
    assert!(
        matches!(
            m.write(0x2800, &[1]),
            Err(EmulatorError::PermissionDenied { .. })
        ),
        "a write through a hint to a re-protected copied page must see the new permissions"
    );
    m.write(0x1800, &[1])
        .expect("the hint keys 0x2000 and does not contain 0x1800; the recheck must find the fresh RW copy of page 0x1000");
}
