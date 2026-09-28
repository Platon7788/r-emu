//! The five adapter impls of [`MemoryTrait`]: `Box<dyn MemoryTrait>`,
//! `Rc<M>`, `Rc<dyn MemoryTrait>`, `Arc<M>`, and
//! `Arc<dyn MemoryTrait + Send + Sync>`.
//!
//! # Why this file exists
//!
//! `Engine` is generic over `MemoryTrait` so a backing can be swapped, and
//! these five impls are what make swapping possible — a boxed trait object for
//! "any memory, chosen at run time", the two `Rc` forms for a memory shared
//! with something outside the engine, and the two `Arc` forms for one shared
//! across threads (`rdex::process_trait::VmMemory` is the `dyn` one). Each
//! forwards twelve methods to its inner memory (`stretch_at` since rdex task
//! FUZZ-F1 round 1, tested in `stretch_at` below), and forwarding is exactly the
//! kind of code nobody writes a test for.
//!
//! A mutation run over `src/memory.rs` said so plainly: 66 of the file's 95
//! surviving mutants lived in the original three impls (the `Arc` pair came
//! later, by the same rule), and *every* method of *every* one of them could
//! be replaced by `Ok(())`, `None`, `true` or `false` without
//! a single test in the workspace failing. Three of those survivors were worse
//! than a wrong answer: the `Rc::strong_count(self) > 1` guard — which exists to
//! turn an aliasing bug into a named panic instead of a silent one — could be
//! flipped to `>= 1`, making every write panic, and nothing noticed.
//!
//! # What is asserted
//!
//! Each adapter is driven through the whole trait and compared against what the
//! same operations do on a bare `OwnedMemory`: forwarding means "the adapter is
//! not observable", so the assertion is that the answers are identical, not
//! merely plausible. The `Rc` and `Arc` guards are pinned from *both* sides,
//! which is what a boundary needs: with one handle every mutating method must
//! work, and with a second handle alive every one of them must panic with its
//! own message.

use std::rc::Rc;
use std::sync::Arc;

use remu64::memory::{MemoryTrait, OwnedMemory};
use remu64::{EmulatorError, Permission};

const PAGE: u64 = 0x1000;
const A: u64 = 0x1_0000;
const B: u64 = 0x1_1000;
/// Nothing is ever mapped here.
const UNMAPPED: u64 = 0x9_0000;

const PATTERN: [u8; 4] = [0xDE, 0xAD, 0xBE, 0xEF];

/// The layout every adapter below is driven through, so the expected answers
/// are the same for all of them.
fn seed<M: MemoryTrait>(memory: &mut M) {
    memory.map(A, PAGE as usize, Permission::ALL).unwrap();
    memory
        .map(B, PAGE as usize, Permission::READ | Permission::WRITE)
        .unwrap();
    memory.write(A, &PATTERN).unwrap();
}

/// Drive the whole trait and return an answer for every method, so a forwarding
/// impl can be compared against the memory it forwards to rather than against a
/// hand-written expectation.
///
/// Taking `&mut` and returning owned data keeps this usable for `Box<dyn ..>`,
/// `Rc<M>`, `Rc<dyn ..>` and their `Arc` twins alike, none of which can hand
/// out a borrow of the inner memory.
#[derive(Debug, PartialEq, Eq)]
struct Answers {
    is_mapped: (bool, bool),
    permissions: (Option<u32>, Option<u32>),
    region: Option<(u64, u64, u32)>,
    region_mut: Option<(u64, u64, u32)>,
    read: Result<Vec<u8>, String>,
    read_unmapped: Result<Vec<u8>, String>,
    after_write: Vec<u8>,
    after_write_code: Vec<u8>,
    after_protect: Option<u32>,
    after_unmap: bool,
}

fn describe<E: std::fmt::Debug>(e: E) -> String {
    format!("{e:?}")
}

fn exercise<M: MemoryTrait>(memory: &mut M) -> Answers {
    let is_mapped = (memory.is_mapped(A), memory.is_mapped(UNMAPPED));
    let permissions = (
        memory.permissions(A).ok().map(|p| p.bits()),
        memory.permissions(UNMAPPED).ok().map(|p| p.bits()),
    );
    let region = memory
        .find_region(A)
        .map(|r| (r.start(), r.end(), r.permissions.bits()));
    let region_mut = memory
        .find_region_mut(A)
        .map(|r| (r.start(), r.end(), r.permissions.bits()));

    let mut buf = [0u8; 4];
    let read = memory
        .read(A, &mut buf)
        .map(|()| buf.to_vec())
        .map_err(describe);
    let read_unmapped = memory
        .read(UNMAPPED, &mut buf)
        .map(|()| buf.to_vec())
        .map_err(describe);

    memory.write(B, &[1, 2, 3, 4]).unwrap();
    let mut got = [0u8; 4];
    memory.read(B, &mut got).unwrap();
    let after_write = got.to_vec();

    // `write_code` ignores permissions, so it must reach a page that `write`
    // could not: drop WRITE from B first.
    memory.protect(B, PAGE as usize, Permission::READ).unwrap();
    assert!(
        matches!(
            memory.write(B, &[9, 9, 9, 9]),
            Err(EmulatorError::PermissionDenied { .. })
        ),
        "B is READ-only now, so an ordinary write must be denied"
    );
    memory.write_code(B, &[5, 6, 7, 8]).unwrap();
    memory.read(B, &mut got).unwrap();
    let after_write_code = got.to_vec();
    let after_protect = memory.permissions(B).ok().map(|p| p.bits());

    memory.unmap(B, PAGE as usize).unwrap();
    let after_unmap = memory.is_mapped(B);

    Answers {
        is_mapped,
        permissions,
        region,
        region_mut,
        read,
        read_unmapped,
        after_write,
        after_write_code,
        after_protect,
        after_unmap,
    }
}

/// What a bare `OwnedMemory` answers. Every adapter must answer the same.
fn reference() -> Answers {
    let mut owned = OwnedMemory::new();
    seed(&mut owned);
    exercise(&mut owned)
}

#[test]
fn a_boxed_trait_object_forwards_every_method_to_the_memory_inside_it() {
    let mut boxed: Box<dyn MemoryTrait> = Box::new(OwnedMemory::new());
    seed(&mut boxed);
    assert_eq!(exercise(&mut boxed), reference());
}

#[test]
fn an_rc_of_a_concrete_memory_forwards_every_method_to_the_memory_inside_it() {
    let mut shared = Rc::new(OwnedMemory::new());
    seed(&mut shared);
    assert_eq!(exercise(&mut shared), reference());
}

#[test]
fn an_rc_of_a_trait_object_forwards_every_method_to_the_memory_inside_it() {
    let mut shared: Rc<dyn MemoryTrait> = Rc::new(OwnedMemory::new());
    seed(&mut shared);
    assert_eq!(exercise(&mut shared), reference());
}

#[test]
fn an_arc_of_a_concrete_memory_forwards_every_method_to_the_memory_inside_it() {
    let mut shared = Arc::new(OwnedMemory::new());
    seed(&mut shared);
    assert_eq!(exercise(&mut shared), reference());
}

#[test]
fn an_arc_of_a_trait_object_forwards_every_method_to_the_memory_inside_it() {
    let mut shared: Arc<dyn MemoryTrait + Send + Sync> = Arc::new(OwnedMemory::new());
    seed(&mut shared);
    assert_eq!(exercise(&mut shared), reference());
}

// ---------------------------------------------------------------------------
// The `Rc` and `Arc` aliasing guards, from both sides.
//
// Each mutating method on all four shared-pointer impls checks
// `strong_count(self) > 1` and panics with its own message. The forwarding
// tests above hold the guard's *false* side: with one handle, all six methods
// must work, so a guard widened to `>= 1` (or narrowed to `== 1`) fails them.
// The tests below hold the *true* side, one per method per impl, and they
// assert the message rather than merely that something panicked - which is
// what catches a guard weakened to `< 1`, where the check falls through and
// `get_mut(..).unwrap()` panics with an unrelated message a few lines later.
// ---------------------------------------------------------------------------

/// A second handle makes `$body` panic with `$msg`. `Clone::clone` rather than
/// `Rc::clone` so the one macro serves the `Arc` impls too.
macro_rules! aliased {
    ($name:ident, $ctor:expr, $msg:literal, |$m:ident| $body:expr) => {
        #[test]
        #[should_panic(expected = $msg)]
        fn $name() {
            let mut $m = $ctor;
            seed(&mut $m);
            let _second_handle = Clone::clone(&$m);
            let _ = $body;
        }
    };
}

fn rc_owned() -> Rc<OwnedMemory> {
    Rc::new(OwnedMemory::new())
}

fn rc_dyn() -> Rc<dyn MemoryTrait> {
    Rc::new(OwnedMemory::new())
}

fn arc_owned() -> Arc<OwnedMemory> {
    Arc::new(OwnedMemory::new())
}

fn arc_dyn() -> Arc<dyn MemoryTrait + Send + Sync> {
    Arc::new(OwnedMemory::new())
}

aliased!(
    an_aliased_rc_refuses_find_region_mut,
    rc_owned(),
    "Cannot get mutable reference to Rc with multiple references",
    |m| m.find_region_mut(A)
);
aliased!(
    an_aliased_rc_refuses_write,
    rc_owned(),
    "Cannot write to Rc with multiple references",
    |m| m.write(A, &PATTERN)
);
aliased!(
    an_aliased_rc_refuses_write_code,
    rc_owned(),
    "Cannot write to Rc with multiple references",
    |m| m.write_code(A, &PATTERN)
);
aliased!(
    an_aliased_rc_refuses_map,
    rc_owned(),
    "Cannot map to Rc with multiple references",
    |m| m.map(UNMAPPED, PAGE as usize, Permission::ALL)
);
aliased!(
    an_aliased_rc_refuses_unmap,
    rc_owned(),
    "Cannot unmap from Rc with multiple references",
    |m| m.unmap(A, PAGE as usize)
);
aliased!(
    an_aliased_rc_refuses_protect,
    rc_owned(),
    "Cannot protect Rc with multiple references",
    |m| m.protect(A, PAGE as usize, Permission::READ)
);

aliased!(
    an_aliased_dyn_rc_refuses_find_region_mut,
    rc_dyn(),
    "Cannot get mutable reference to Rc<dyn MemoryTrait> with multiple references",
    |m| m.find_region_mut(A)
);
aliased!(
    an_aliased_dyn_rc_refuses_write,
    rc_dyn(),
    "Cannot write to Rc<dyn MemoryTrait> with multiple references",
    |m| m.write(A, &PATTERN)
);
aliased!(
    an_aliased_dyn_rc_refuses_write_code,
    rc_dyn(),
    "Cannot write to Rc<dyn MemoryTrait> with multiple references",
    |m| m.write_code(A, &PATTERN)
);
aliased!(
    an_aliased_dyn_rc_refuses_map,
    rc_dyn(),
    "Cannot map to Rc<dyn MemoryTrait> with multiple references",
    |m| m.map(UNMAPPED, PAGE as usize, Permission::ALL)
);
aliased!(
    an_aliased_dyn_rc_refuses_unmap,
    rc_dyn(),
    "Cannot unmap from Rc<dyn MemoryTrait> with multiple references",
    |m| m.unmap(A, PAGE as usize)
);
aliased!(
    an_aliased_dyn_rc_refuses_protect,
    rc_dyn(),
    "Cannot protect Rc<dyn MemoryTrait> with multiple references",
    |m| m.protect(A, PAGE as usize, Permission::READ)
);

aliased!(
    an_aliased_arc_refuses_find_region_mut,
    arc_owned(),
    "Cannot get mutable reference to Arc with multiple references",
    |m| m.find_region_mut(A)
);
aliased!(
    an_aliased_arc_refuses_write,
    arc_owned(),
    "Cannot write to Arc with multiple references",
    |m| m.write(A, &PATTERN)
);
aliased!(
    an_aliased_arc_refuses_write_code,
    arc_owned(),
    "Cannot write to Arc with multiple references",
    |m| m.write_code(A, &PATTERN)
);
aliased!(
    an_aliased_arc_refuses_map,
    arc_owned(),
    "Cannot map to Arc with multiple references",
    |m| m.map(UNMAPPED, PAGE as usize, Permission::ALL)
);
aliased!(
    an_aliased_arc_refuses_unmap,
    arc_owned(),
    "Cannot unmap from Arc with multiple references",
    |m| m.unmap(A, PAGE as usize)
);
aliased!(
    an_aliased_arc_refuses_protect,
    arc_owned(),
    "Cannot protect Arc with multiple references",
    |m| m.protect(A, PAGE as usize, Permission::READ)
);

aliased!(
    an_aliased_dyn_arc_refuses_find_region_mut,
    arc_dyn(),
    "Cannot get mutable reference to Arc<dyn MemoryTrait> with multiple references",
    |m| m.find_region_mut(A)
);
aliased!(
    an_aliased_dyn_arc_refuses_write,
    arc_dyn(),
    "Cannot write to Arc<dyn MemoryTrait> with multiple references",
    |m| m.write(A, &PATTERN)
);
aliased!(
    an_aliased_dyn_arc_refuses_write_code,
    arc_dyn(),
    "Cannot write to Arc<dyn MemoryTrait> with multiple references",
    |m| m.write_code(A, &PATTERN)
);
aliased!(
    an_aliased_dyn_arc_refuses_map,
    arc_dyn(),
    "Cannot map to Arc<dyn MemoryTrait> with multiple references",
    |m| m.map(UNMAPPED, PAGE as usize, Permission::ALL)
);
aliased!(
    an_aliased_dyn_arc_refuses_unmap,
    arc_dyn(),
    "Cannot unmap from Arc<dyn MemoryTrait> with multiple references",
    |m| m.unmap(A, PAGE as usize)
);
aliased!(
    an_aliased_dyn_arc_refuses_protect,
    arc_dyn(),
    "Cannot protect Arc<dyn MemoryTrait> with multiple references",
    |m| m.protect(A, PAGE as usize, Permission::READ)
);

/// `MemoryTrait::stretch_at` (rdex task FUZZ-F1 round 1): what a memory
/// knows about the bytes from an address on without reading them. Every
/// answer is held to the reads it promises: a stretch said to be absent
/// fails every read, one said to be held is mapped.
mod stretch_at {
    use std::sync::Arc;

    use remu64::Permission;
    use remu64::memory::{CowMemory, MemoryTrait, OwnedMemory, Stretch};

    const PAGE: u64 = 0x1000;

    fn owned() -> OwnedMemory {
        let mut memory = OwnedMemory::new();
        memory.map(0x10000, 0x2000, Permission::READ).unwrap();
        memory
            .map(0x20000, 0x1000, Permission::READ | Permission::WRITE)
            .unwrap();
        memory
    }

    /// Every address of every stretch answers as the stretch promised.
    fn holds_to_its_promises(memory: &dyn MemoryTrait, from: u64, to: u64) {
        let mut at = from;
        while at < to {
            let stretch = memory.stretch_at(at);
            let end = match stretch {
                Stretch::Absent { end } => {
                    for page in (at..end.min(to)).step_by(PAGE as usize) {
                        assert!(!memory.is_mapped(page), "{page:#x} said absent");
                    }
                    end
                }
                Stretch::Held { end } => {
                    for page in (at..end.min(to)).step_by(PAGE as usize) {
                        assert!(memory.is_mapped(page), "{page:#x} said held");
                    }
                    end
                }
                Stretch::Zero { end } => {
                    let mut byte = [1u8];
                    for page in (at..end.min(to)).step_by(PAGE as usize) {
                        memory.read(page, &mut byte).unwrap();
                        assert_eq!(byte, [0], "{page:#x} said zero");
                    }
                    end
                }
                other => panic!("an owned memory knows its regions: {other:?} at {at:#x}"),
            };
            assert!(end > at, "a stretch ends above where it was asked");
            at = end;
        }
    }

    #[test]
    fn an_owned_memory_answers_its_regions_and_the_gaps_between() {
        let memory = owned();
        assert_eq!(memory.stretch_at(0), Stretch::Absent { end: 0x10000 });
        assert_eq!(memory.stretch_at(0x10800), Stretch::Held { end: 0x12000 });
        assert_eq!(memory.stretch_at(0x12000), Stretch::Absent { end: 0x20000 });
        assert_eq!(
            memory.stretch_at(0x21000),
            Stretch::Absent { end: u64::MAX }
        );
        holds_to_its_promises(&memory, 0, 0x30000);
    }

    #[test]
    fn a_copy_on_write_memory_cuts_the_bases_answer_at_its_own_pages() {
        let base: Arc<dyn MemoryTrait + Send + Sync> = Arc::new(owned());
        let mut memory = CowMemory::new(base);
        memory.map(0x14000, 0x1000, Permission::READ).unwrap();
        assert_eq!(memory.stretch_at(0x12000), Stretch::Absent { end: 0x14000 });
        assert_eq!(memory.stretch_at(0x14000), Stretch::Held { end: 0x15000 });
        assert_eq!(memory.stretch_at(0x15000), Stretch::Absent { end: 0x20000 });
        assert_eq!(memory.stretch_at(0x10000), Stretch::Held { end: 0x12000 });
        holds_to_its_promises(&memory, 0, 0x30000);
    }

    #[test]
    fn a_memory_that_says_nothing_is_unknown_everywhere() {
        struct Silent(OwnedMemory);
        impl MemoryTrait for Silent {
            fn find_region(&self, addr: u64) -> Option<remu64::memory::MemoryRegionRef<'_>> {
                self.0.find_region(addr)
            }
            fn find_region_mut(
                &mut self,
                addr: u64,
            ) -> Option<remu64::memory::MemoryRegionMut<'_>> {
                self.0.find_region_mut(addr)
            }
            fn permissions(&self, addr: u64) -> remu64::Result<Permission> {
                self.0.permissions(addr)
            }
            fn map(&mut self, addr: u64, size: usize, perms: Permission) -> remu64::Result<()> {
                self.0.map(addr, size, perms)
            }
            fn unmap(&mut self, addr: u64, size: usize) -> remu64::Result<()> {
                self.0.unmap(addr, size)
            }
            fn protect(&mut self, addr: u64, size: usize, perms: Permission) -> remu64::Result<()> {
                self.0.protect(addr, size, perms)
            }
        }
        let silent = Silent(owned());
        assert_eq!(silent.stretch_at(0x10000), Stretch::Unknown);
        // Through the forwarding impls the owned memory's answer arrives.
        let boxed: Box<dyn MemoryTrait> = Box::new(owned());
        assert_eq!(boxed.stretch_at(0x10000), Stretch::Held { end: 0x12000 });
        let shared: Arc<OwnedMemory> = Arc::new(owned());
        assert_eq!(shared.stretch_at(0x12000), Stretch::Absent { end: 0x20000 });
    }

    /// Every impl that forwards to another memory forwards `stretch_at` (rdex
    /// task FUZZ-F1 fix round 1, M7): `Box<dyn>`, `Rc<M>`, `Rc<dyn>`,
    /// `Arc<M>` and `Arc<dyn + Send + Sync>` answer, at every probe, what the
    /// memory inside answers — which is never `Unknown` for an
    /// `OwnedMemory`, so one that fell back to the default would be seen.
    /// The copy-on-write memory is not a forward (it answers from its own
    /// pages first) and has its own test above; rdex's `&MinidumpMemory`
    /// and `DumpWithDiskImages` are pinned in rdex's `captured_regions_test`.
    #[test]
    fn every_forwarding_impl_answers_what_its_memory_answers() {
        use std::rc::Rc;
        let inner = owned();
        let probes: Vec<u64> = (0..0x30000)
            .step_by(0x400)
            .chain([0x0fff, 0x11fff, 0x12000, 0x20fff, 0x21000, u64::MAX])
            .collect();
        let want: Vec<Stretch> = probes.iter().map(|&at| inner.stretch_at(at)).collect();
        assert!(!want.contains(&Stretch::Unknown));
        type Answer = Box<dyn Fn(u64) -> Stretch>;
        let forwards: [(&str, Answer); 5] = [
            ("Box<dyn MemoryTrait>", {
                let m: Box<dyn MemoryTrait> = Box::new(owned());
                Box::new(move |at| m.stretch_at(at))
            }),
            ("Rc<OwnedMemory>", {
                let m: Rc<OwnedMemory> = Rc::new(owned());
                Box::new(move |at| m.stretch_at(at))
            }),
            ("Rc<dyn MemoryTrait>", {
                let m: Rc<dyn MemoryTrait> = Rc::new(owned());
                Box::new(move |at| m.stretch_at(at))
            }),
            ("Arc<OwnedMemory>", {
                let m: Arc<OwnedMemory> = Arc::new(owned());
                Box::new(move |at| m.stretch_at(at))
            }),
            ("Arc<dyn MemoryTrait + Send + Sync>", {
                let m: Arc<dyn MemoryTrait + Send + Sync> = Arc::new(owned());
                Box::new(move |at| m.stretch_at(at))
            }),
        ];
        for (name, forward) in &forwards {
            let got: Vec<Stretch> = probes.iter().map(|&at| forward(at)).collect();
            assert_eq!(got, want, "{name} does not answer what its memory answers");
        }
    }
}
