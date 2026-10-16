//! What a **hostile but well-formed** image does to type recovery — the
//! shapes seat 3 of the review protocol built by hand, kept as tests
//! rather than as a paragraph in a review (wave 6 task 6, fix round 1).
//!
//! Every image here is laid with `pe_fixture::Fixture`: a real PE32+ that
//! `PeImage::load` accepts, with nothing malformed in it. What makes each
//! hostile is a *shape* — a base chain 60,000 links long, a base graph with
//! a cycle in it, a vtable slot pointing at another module — that no
//! compiler emits and that every per-object ceiling is happy with.
//!
//! The Itanium `__cxxabiv1` vtables are handed in through
//! [`RecoverOptions::known_cxxabi_vtables`] rather than laid, because what
//! is under test is the graph, not the runtime-vtable resolution.

mod pe_fixture;

use std::collections::BTreeSet;

use pe_fixture::{Fixture, PREFERRED_BASE_64, RDATA_RVA, Section, TEXT_RVA};
use rdex::pe_image::PeImage;
use rdex::rtti::{self, ClassId, PathSearchCap, RecoverOptions, SlotKind, VTableEnd};
use remu64::memory::{MemoryRegionMut, MemoryRegionRef, MemoryTrait, Permission};

/// Where the (unlaid) `__cxxabiv1::__si_class_type_info` vtable's address
/// point is said to be: outside every section of the image, so nothing in
/// the file can be mistaken for it.
const ABI_SI_VTABLE: u64 = PREFERRED_BASE_64 + 0x9000;

fn options() -> RecoverOptions {
    let mut options = RecoverOptions::new();
    options.known_cxxabi_vtables = vec![(
        "_ZTVN10__cxxabiv120__si_class_type_infoE".to_string(),
        ABI_SI_VTABLE,
    )];
    options
}

/// `n` `__si_class_type_info` objects — `[vptr][__type_name][__base_type]`,
/// 24 bytes each — chained head to tail, each with its own `_ZTS` name, in
/// one `.rdata` section. `link(i)` says which object `i`'s `__base_type`
/// points at; returning `None` makes `i` a root.
fn chained_typeinfos(n: usize, link: impl Fn(usize) -> Option<usize>) -> (Vec<u8>, Vec<u64>) {
    let names: Vec<String> = (0..n)
        .map(|i| format!("{}C{i}", format!("C{i}").len()))
        .collect();
    let name_bytes: usize = names.iter().map(|s| s.len() + 1).sum();
    let objects = RDATA_RVA as usize + name_bytes;
    // 8-align the objects.
    let objects = objects.div_ceil(8) * 8;
    let mut rdata = vec![0u8; objects - RDATA_RVA as usize + n * 24];
    let mut at = 0usize;
    let mut name_va = Vec::with_capacity(n);
    for name in &names {
        name_va.push(PREFERRED_BASE_64 + RDATA_RVA as u64 + at as u64);
        rdata[at..at + name.len()].copy_from_slice(name.as_bytes());
        at += name.len() + 1;
    }
    let object_va: Vec<u64> = (0..n)
        .map(|i| PREFERRED_BASE_64 + objects as u64 + (i * 24) as u64)
        .collect();
    for (i, name) in name_va.iter().enumerate() {
        let start = objects - RDATA_RVA as usize + i * 24;
        rdata[start..start + 8].copy_from_slice(&ABI_SI_VTABLE.to_le_bytes());
        rdata[start + 8..start + 16].copy_from_slice(&name.to_le_bytes());
        let base = link(i).map(|j| object_va[j]).unwrap_or(0);
        rdata[start + 16..start + 24].copy_from_slice(&base.to_le_bytes());
    }
    (rdata, object_va)
}

fn image_of(rdata: Vec<u8>) -> Vec<u8> {
    // `SizeOfImage` has to cover the sections: a 60,000-object chain is a
    // 1.5 MB `.rdata`, and an image whose header and section table
    // disagree is refused by the loader before any of this is reached.
    let end = RDATA_RVA as usize + rdata.len();
    let size_of_image = (end.div_ceil(0x1000) * 0x1000 + 0x1000) as u32;
    Fixture::x64()
        .size_of_image(size_of_image)
        .section(Section::text(vec![0xC3; 16]))
        .section(Section::rdata(rdata))
        .build()
}

/// **The review's H1 image.** 60,000 `__si_class_type_info` objects chained
/// head to tail: nothing malformed, every per-class ceiling satisfied
/// (`all_bases` truncates at `MAX_RTTI_TREE_DEPTH`), and before this fix
/// `recover_types_with` returned `Ok` with no diagnostic and the first
/// `paths_to` aborted the process with `STATUS_STACK_OVERFLOW`.
///
/// Now: the scan **names** the over-deep chain (`PE0042`), `paths_to`
/// returns a bounded answer, and `try_paths_to` says which bound it hit.
#[test]
fn a_sixty_thousand_link_base_chain_is_named_and_the_search_is_bounded() {
    const LINKS: usize = 60_000;
    let (rdata, _) = chained_typeinfos(LINKS, |i| (i + 1 < LINKS).then_some(i + 1));
    let file = image_of(rdata);
    let image = PeImage::load(&file).expect("a well-formed PE32+");
    let started = std::time::Instant::now();
    let info = rtti::recover_types_with(&image, None, &options()).expect("scans");
    eprintln!(
        "hostile chain: {} classes in {:?}",
        info.classes.len(),
        started.elapsed()
    );
    info.validate().expect("ids in range");
    assert_eq!(info.classes.len(), LINKS);

    // The scan names the shape, where every other ceiling in this task
    // names its own.
    let named: Vec<String> = info
        .diagnostics
        .by_code("PE0042")
        .iter()
        .map(|d| d.to_string())
        .collect();
    assert!(
        !named.is_empty(),
        "the scan says nothing about a 60,000-link chain: {}",
        info.diagnostics
    );
    eprintln!(
        "hostile chain: {} PE0042 entries, first: {}",
        named.len(),
        named[0]
    );
    assert!(
        named
            .iter()
            .any(|d| d.contains("MAX_HIERARCHY_PATH_DEPTH") && d.contains("chain of direct bases")),
        "{named:?}"
    );
    assert!(
        named
            .iter()
            .any(|d| d.contains("class(es) have a base chain")),
        "the summary line names how many: {named:?}"
    );

    // And the accessor the brief's own interface block names returns.
    let top = info
        .class_by_raw_name("_ZTS2C0")
        .expect("the head of the chain")
        .id;
    let deep = info.classes[LINKS / 2].id;
    let paths = info.hierarchy.paths_to(top, deep);
    eprintln!(
        "hostile chain: paths_to(head, middle) returned {} path(s)",
        paths.len()
    );
    assert!(
        paths.is_empty(),
        "the target is past the depth bound, so nothing reaches it"
    );
    match info.hierarchy.try_paths_to(top, deep) {
        Err(truncated) => {
            eprintln!("hostile chain: {truncated}");
            assert!(
                matches!(truncated.cap, PathSearchCap::Depth { cap: 64, .. }),
                "{:?}",
                truncated.cap
            );
        }
        Ok(paths) => panic!(
            "the search must say it stopped, not answer {} paths",
            paths.len()
        ),
    }
    // A target inside the bound is still answered exactly.
    let near = info.classes[3].id;
    let paths = info
        .hierarchy
        .try_paths_to(top, near)
        .expect("inside the bound");
    assert_eq!(paths.len(), 1);
    assert_eq!(paths[0].len(), 3);
    // `path_to` (the single-path door) is bounded with it.
    assert!(info.hierarchy.path_to(top, deep).is_none());
    assert_eq!(info.hierarchy.path_to(top, near).map(|p| p.len()), Some(3));
}

/// A **cyclic** base graph: `C0`'s base is `C1`, `C1`'s base is `C0`. No
/// compiler emits it; a hostile file can. The cycle guard is what stops
/// the search revisiting, and this is what makes deleting it (the review's
/// INJ-F) red — before this test, no image in the suite had a base chain
/// longer than three hops and the guard could be removed unnoticed.
#[test]
fn a_cyclic_base_graph_terminates_and_answers_each_path_once() {
    let (rdata, _) = chained_typeinfos(2, |i| Some(1 - i));
    let file = image_of(rdata);
    let image = PeImage::load(&file).expect("a well-formed PE32+");
    let info = rtti::recover_types_with(&image, None, &options()).expect("scans");
    assert_eq!(info.classes.len(), 2);
    let a = info.class_by_raw_name("_ZTS2C0").expect("C0").id;
    let b = info.class_by_raw_name("_ZTS2C1").expect("C1").id;
    // Each direction is exactly one path — the cycle is walked once, not
    // once per depth up to the cap.
    let ab = info.hierarchy.try_paths_to(a, b).expect("bounded");
    let ba = info.hierarchy.try_paths_to(b, a).expect("bounded");
    eprintln!(
        "cyclic graph: C0→C1 {} path(s), C1→C0 {} path(s)",
        ab.len(),
        ba.len()
    );
    assert_eq!((ab.len(), ba.len()), (1, 1));
    assert_eq!(ab[0].len(), 1);
    // A class is not its own base, even around a cycle.
    assert!(
        info.hierarchy
            .try_paths_to(a, a)
            .expect("bounded")
            .is_empty()
    );
    // The graph is not deep, so the scan says nothing about depth.
    assert!(
        info.diagnostics
            .by_code("PE0042")
            .iter()
            .all(|d| !d.message.contains("chain of direct bases")),
        "{}",
        info.diagnostics
    );
}

/// A star: one base with 512 direct deriveds, each of which is also a base
/// of the next — the shape whose *path count* a depth cap alone does not
/// bound. Here it stays small; the assertion is that the answer is exact
/// and the search says so.
#[test]
fn a_wide_graph_is_answered_exactly_and_says_it_was_not_truncated() {
    const WIDTH: usize = 512;
    let (rdata, _) = chained_typeinfos(WIDTH, |i| (i > 0).then_some(0));
    let file = image_of(rdata);
    let image = PeImage::load(&file).expect("a well-formed PE32+");
    let info = rtti::recover_types_with(&image, None, &options()).expect("scans");
    assert_eq!(info.classes.len(), WIDTH);
    let root = info.class_by_raw_name("_ZTS2C0").expect("C0").id;
    let derived: Vec<ClassId> = info.hierarchy.derived_of(root).to_vec();
    assert_eq!(derived.len(), WIDTH - 1);
    for id in derived.iter().take(8) {
        let paths = info.hierarchy.try_paths_to(*id, root).expect("exact");
        assert_eq!(paths.len(), 1);
    }
    assert!(info.hierarchy.roots().contains(&root));
}

// ---------------------------------------------------------------------------
// The stack of diamonds — bounded *work*, not only a bounded answer
// ---------------------------------------------------------------------------

/// Where the (unlaid) `__vmi_class_type_info` and `__class_type_info`
/// vtables' address points are said to be.
const ABI_VMI_VTABLE: u64 = PREFERRED_BASE_64 + 0x9100;
const ABI_CLASS_VTABLE: u64 = PREFERRED_BASE_64 + 0x9200;

fn diamond_options() -> RecoverOptions {
    let mut options = RecoverOptions::new();
    options.known_cxxabi_vtables = vec![
        (
            "_ZTVN10__cxxabiv121__vmi_class_type_infoE".to_string(),
            ABI_VMI_VTABLE,
        ),
        (
            "_ZTVN10__cxxabiv117__class_type_infoE".to_string(),
            ABI_CLASS_VTABLE,
        ),
    ];
    options
}

/// `layers` layers of two classes each, every class deriving from **both**
/// classes of the layer below, on top of two base classes with no bases of
/// their own — a stack of diamonds. Every object is a legal
/// `__vmi_class_type_info` (`[vptr][__type_name][__flags][__base_count]`
/// then `[__base_type][__offset_flags]` per base, the flags word a 4-byte
/// `long`); nothing is malformed, and the graph is only `layers` hops
/// deep, so the depth naming never fires. The number of *paths* from the
/// top to a bottom class is 2^(`layers` − 1).
/// The `_ZTS` name of class `i` in these images — the identifier is
/// length-prefixed, so `C0` is `_ZTS2C0` and `C48` is `_ZTS3C48`.
fn raw_name(i: usize) -> String {
    format!("_ZTS{}C{i}", format!("C{i}").len())
}

fn layered_diamond(layers: usize) -> Vec<u8> {
    let total = 2 * layers + 2;
    let names: Vec<String> = (0..total)
        .map(|i| format!("{}C{i}", format!("C{i}").len()))
        .collect();
    let name_bytes: usize = names.iter().map(|s| s.len() + 1).sum();
    let objects = (RDATA_RVA as usize + name_bytes).div_ceil(8) * 8;
    // A vmi with two bases is 24 + 2 * 16 bytes; a plain one is 16.
    let size_of = |i: usize| if i < 2 * layers { 24 + 2 * 16 } else { 16 };
    let span: usize = (0..total).map(size_of).sum();
    let mut rdata = vec![0u8; objects - RDATA_RVA as usize + span];
    let mut at = 0usize;
    let mut name_va = Vec::with_capacity(total);
    for name in &names {
        name_va.push(PREFERRED_BASE_64 + RDATA_RVA as u64 + at as u64);
        rdata[at..at + name.len()].copy_from_slice(name.as_bytes());
        at += name.len() + 1;
    }
    let mut object_at = Vec::with_capacity(total);
    let mut cursor = objects - RDATA_RVA as usize;
    for i in 0..total {
        object_at.push(cursor);
        cursor += size_of(i);
    }
    let va_of = |i: usize| PREFERRED_BASE_64 + RDATA_RVA as u64 + object_at[i] as u64;
    for i in 0..total {
        let start = object_at[i];
        let vptr = if i < 2 * layers {
            ABI_VMI_VTABLE
        } else {
            ABI_CLASS_VTABLE
        };
        rdata[start..start + 8].copy_from_slice(&vptr.to_le_bytes());
        rdata[start + 8..start + 16].copy_from_slice(&name_va[i].to_le_bytes());
        if i >= 2 * layers {
            continue;
        }
        // `__flags` 0, `__base_count` 2, then both classes of the layer
        // below, public and non-virtual, at two distinct offsets.
        rdata[start + 20..start + 24].copy_from_slice(&2u32.to_le_bytes());
        let below = 2 * (i / 2 + 1);
        for (k, base) in [below, below + 1].into_iter().enumerate() {
            let entry = start + 24 + k * 16;
            rdata[entry..entry + 8].copy_from_slice(&va_of(base).to_le_bytes());
            // offset << 8 | __public_mask
            let offset_flags: i32 = ((k as i32 * 8) << 8) | 2;
            rdata[entry + 8..entry + 12].copy_from_slice(&offset_flags.to_le_bytes());
        }
    }
    rdata
}

/// **The re-review's R2 image**, and the finding of that round. 24 layers
/// of two classes each, each deriving from both of the next: a `.rdata` of
/// about 3 KB, nothing malformed, and *under* the depth cap the previous
/// round added — so no refusal of this crate's fires on it.
///
/// Before this round it scanned in **49.6 s** (×4 per two further layers:
/// ~4 hours at 64 classes) and one `paths_to` at an unreachable target took
/// 797 ms with nothing incrementing the path count. Both are the same
/// mistake: a bound on the **answer** is not a bound on the **work**.
///
/// The wall-clock assertions here are deliberately generous — this repo
/// does not gate on absolute times — and their job is to fail loudly if
/// the exponential comes back, not to measure this host.
#[test]
fn a_stack_of_diamonds_scans_fast_and_bounds_both_searches() {
    const LAYERS: usize = 24;
    let file = image_of(layered_diamond(LAYERS));
    let image = PeImage::load(&file).expect("a well-formed PE32+");
    let started = std::time::Instant::now();
    let info = rtti::recover_types_with(&image, None, &diamond_options()).expect("scans");
    let scan = started.elapsed();
    eprintln!(
        "stacked diamonds: {} classes ({} bytes of .rdata) in {scan:?}",
        info.classes.len(),
        file.len()
    );
    info.validate().expect("ids in range");
    assert_eq!(info.classes.len(), 2 * LAYERS + 2);
    assert!(
        scan < std::time::Duration::from_secs(20),
        "the scan took {scan:?}: 48 classes of stacked diamonds is a path enumeration unless the closure is bounded by its length and the depth check is memoised"
    );
    // The bound that did it is named, not silent.
    let closure: Vec<String> = info
        .diagnostics
        .by_code("PE0042")
        .iter()
        .filter(|d| d.message.contains("MAX_RTTI_BASES_PER_CLASS"))
        .map(|d| d.to_string())
        .collect();
    assert!(
        !closure.is_empty(),
        "the truncated transitive closure is named: {}",
        info.diagnostics
    );
    eprintln!("stacked diamonds: {}", closure[0]);
    // The scan-time depth naming does **not** fire: 24 hops is well under
    // MAX_HIERARCHY_PATH_DEPTH, which is what makes this image the one the
    // previous round's fix did not catch.
    assert!(
        info.diagnostics
            .by_code("PE0042")
            .iter()
            .all(|d| !d.message.contains("chain of direct bases")),
        "{}",
        info.diagnostics
    );

    let top = info.class_by_raw_name(&raw_name(0)).expect("the top").id;
    let other = info.class_by_raw_name(&raw_name(1)).expect("its twin").id;
    let bottom = info
        .class_by_raw_name(&raw_name(2 * LAYERS))
        .expect("the bottom")
        .id;

    // A **reachable** target: 2^23 paths, bounded by the path cap.
    let started = std::time::Instant::now();
    let reachable = info.hierarchy.try_paths_to(top, bottom);
    let took = started.elapsed();
    eprintln!("stacked diamonds: paths_to(top, bottom) in {took:?}");
    match reachable {
        Err(truncated) => eprintln!("stacked diamonds: {truncated}"),
        Ok(paths) => panic!("2^23 paths cannot be answered whole: {}", paths.len()),
    }
    assert!(took < std::time::Duration::from_secs(10), "{took:?}");

    // An **unreachable** target — the top layer's other class is nobody's
    // base — is the case the path cap does not bound: nothing increments
    // while the walk enumerates the whole space. That is what
    // MAX_HIERARCHY_PATH_STEPS is for.
    let started = std::time::Instant::now();
    let unreachable = info.hierarchy.try_paths_to(top, other);
    let took = started.elapsed();
    eprintln!("stacked diamonds: paths_to(top, unreachable) in {took:?}");
    match unreachable {
        Err(truncated) => {
            eprintln!("stacked diamonds: {truncated}");
            assert!(
                matches!(truncated.cap, PathSearchCap::Steps { cap, .. } if cap == rdex::limits::MAX_HIERARCHY_PATH_STEPS),
                "{:?}",
                truncated.cap
            );
            assert!(truncated.found.is_empty());
        }
        Ok(paths) => panic!(
            "the search must say it stopped, not answer {} path(s) after enumerating 2^23",
            paths.len()
        ),
    }
    assert!(took < std::time::Duration::from_secs(10), "{took:?}");
}

/// The path cap with an image behind it (re-review R8): 13 layers is
/// 2^12 = 4,096 paths from the top to one bottom class — **exactly**
/// [`MAX_HIERARCHY_PATHS`](rdex::limits::MAX_HIERARCHY_PATHS), answered
/// whole and reported as not truncated. One more layer doubles it and the
/// search says it stopped.
#[test]
fn the_path_cap_is_reached_exactly_by_an_image_and_says_so() {
    const LAYERS: usize = 13;
    let file = image_of(layered_diamond(LAYERS));
    let image = PeImage::load(&file).expect("a well-formed PE32+");
    let info = rtti::recover_types_with(&image, None, &diamond_options()).expect("scans");
    let top = info.class_by_raw_name(&raw_name(0)).expect("the top").id;
    let bottom = info
        .class_by_raw_name(&raw_name(2 * LAYERS))
        .expect("the bottom")
        .id;
    let exact = info
        .hierarchy
        .try_paths_to(top, bottom)
        .expect("exactly the cap is not past it");
    eprintln!("stacked diamonds: 13 layers answered {} paths", exact.len());
    assert_eq!(exact.len(), rdex::limits::MAX_HIERARCHY_PATHS);
    assert!(exact.iter().all(|p| p.len() == LAYERS));

    let file = image_of(layered_diamond(LAYERS + 1));
    let image = PeImage::load(&file).expect("a well-formed PE32+");
    let info = rtti::recover_types_with(&image, None, &diamond_options()).expect("scans");
    let top = info.class_by_raw_name(&raw_name(0)).expect("the top").id;
    let bottom = info
        .class_by_raw_name(&raw_name(2 * (LAYERS + 1)))
        .expect("the bottom")
        .id;
    match info.hierarchy.try_paths_to(top, bottom) {
        Err(truncated) => {
            eprintln!("stacked diamonds: 14 layers {truncated}");
            assert!(
                matches!(truncated.cap, PathSearchCap::Paths { cap, .. } if cap == rdex::limits::MAX_HIERARCHY_PATHS),
                "{:?}",
                truncated.cap
            );
            assert_eq!(truncated.found.len(), rdex::limits::MAX_HIERARCHY_PATHS);
        }
        Ok(paths) => panic!("8,192 paths is past the cap, not {} of them", paths.len()),
    }
}

// ---------------------------------------------------------------------------
// `SlotKind::Foreign` — a vtable slot that points at another module
// ---------------------------------------------------------------------------

/// Two modules in one address space: the image under test, and a second
/// region standing in for whatever a hooked slot points at. Enough of
/// [`MemoryTrait`] for the readers, which only ever read.
struct TwoModules {
    image_base: u64,
    image: Vec<u8>,
    other_base: u64,
    other: Vec<u8>,
}

impl MemoryTrait for TwoModules {
    fn find_region(&self, addr: u64) -> Option<MemoryRegionRef<'_>> {
        if addr >= self.image_base && addr - self.image_base < self.image.len() as u64 {
            return Some(MemoryRegionRef {
                address: self.image_base,
                data: &self.image,
                permissions: Permission::READ,
            });
        }
        if addr >= self.other_base && addr - self.other_base < self.other.len() as u64 {
            return Some(MemoryRegionRef {
                address: self.other_base,
                data: &self.other,
                permissions: Permission::READ | Permission::EXEC,
            });
        }
        None
    }

    fn find_region_mut(&mut self, _addr: u64) -> Option<MemoryRegionMut<'_>> {
        None
    }

    fn permissions(&self, addr: u64) -> remu64::Result<Permission> {
        self.find_region(addr)
            .map(|region| region.permissions)
            .ok_or(remu64::EmulatorError::UnmappedMemory {
                address: addr,
                size: 1,
                kind: remu64::AccessKind::Read,
            })
    }

    fn map(&mut self, _a: u64, _s: usize, _p: Permission) -> remu64::Result<()> {
        Err(remu64::EmulatorError::InvalidArgument("read-only".into()))
    }

    fn unmap(&mut self, _a: u64, _s: usize) -> remu64::Result<()> {
        Err(remu64::EmulatorError::InvalidArgument("read-only".into()))
    }

    fn protect(&mut self, _a: u64, _s: usize, _p: Permission) -> remu64::Result<()> {
        Err(remu64::EmulatorError::InvalidArgument("read-only".into()))
    }
}

/// A vtable whose slots are `[code in this module, an address in another
/// module]` — a hooked slot, or an import thunk the loader rewrote. The
/// reader must call the second slot `SlotKind::Foreign` and end the run
/// with `VTableEnd::Foreign` **naming the value**, because "this slot was
/// hooked" and "this vtable ends here" are different answers and the
/// consumer asks for exactly that difference (review M4).
///
/// The same bytes read as a *file* have no second module to point at, so
/// the same word is `NotCode` — which is the honest answer there, and the
/// second half of this test.
#[test]
fn a_slot_pointing_into_another_module_is_foreign_in_a_dump_and_not_code_in_a_file() {
    // An Itanium vtable: [offset_to_top 0][typeinfo][slot in .text][slot elsewhere].
    let other_base = PREFERRED_BASE_64 + 0x0010_0000;
    let (mut rdata, objects) = chained_typeinfos(1, |_| None);
    let typeinfo = objects[0];
    let vtable_at = RDATA_RVA as usize + rdata.len();
    let vtable_at = vtable_at.div_ceil(8) * 8;
    rdata.resize(vtable_at - RDATA_RVA as usize, 0);
    rdata.extend_from_slice(&0u64.to_le_bytes()); // offset_to_top
    rdata.extend_from_slice(&typeinfo.to_le_bytes()); // typeinfo*
    // [code][a hooked slot in another module][code][0]: the foreign word
    // has the class's own code after it, which is what tells a hooked slot
    // from the first entry of whatever table follows the vtable.
    rdata.extend_from_slice(&(PREFERRED_BASE_64 + TEXT_RVA as u64).to_le_bytes());
    rdata.extend_from_slice(&(other_base + 0x40).to_le_bytes());
    rdata.extend_from_slice(&(PREFERRED_BASE_64 + TEXT_RVA as u64 + 8).to_le_bytes());
    rdata.extend_from_slice(&0u64.to_le_bytes());
    let address_point = PREFERRED_BASE_64 + vtable_at as u64 + 16;
    let file = image_of(rdata);

    // As a file: the foreign word is just a number.
    let image = PeImage::load(&file).expect("loads");
    let from_file = rtti::recover_types_with(&image, None, &options()).expect("scans");
    let vtable = from_file
        .vtable_at(address_point)
        .expect("the vtable is found in the file");
    eprintln!(
        "file: slots {:?}, ended_by {:?}",
        vtable.slots.iter().map(|s| s.kind).collect::<Vec<_>>(),
        vtable.ended_by
    );
    assert_eq!(vtable.slots.len(), 1);
    // `Code`, not `FunctionEntry`: this fixture declares no exception
    // directory, and without `.pdata` the reader will not claim a slot is a
    // function's first byte.
    assert_eq!(vtable.slots[0].kind, SlotKind::Code);
    assert!(
        matches!(vtable.ended_by, VTableEnd::NotCode { value, .. } if value == other_base + 0x40),
        "{:?}",
        vtable.ended_by
    );

    // As a dump whose memory holds the other module: the same word is a
    // slot, and it is `Foreign`.
    let memory = TwoModules {
        image_base: image.base(),
        image: image.image().to_flat(),
        other_base,
        other: vec![0xC3; 0x1000],
    };
    let from_memory = rtti::recover_types_from_memory_with(&memory, image.base(), None, &options())
        .expect("scans");
    let vtable = from_memory
        .vtable_at(address_point)
        .expect("the vtable is found in the dump");
    let kinds: Vec<SlotKind> = vtable.slots.iter().map(|s| s.kind).collect();
    eprintln!("dump: slots {kinds:?}, ended_by {:?}", vtable.ended_by);
    assert_eq!(
        kinds,
        [SlotKind::Code, SlotKind::Foreign, SlotKind::Code],
        "the second slot points into another module the memory holds"
    );
    assert_eq!(vtable.slots[1].va, other_base + 0x40);
    // The run ends after the code slot that follows it, on the zero word —
    // not on the foreign slot.
    assert!(
        matches!(vtable.ended_by, VTableEnd::NotCode { value: 0, .. }),
        "{:?}",
        vtable.ended_by
    );
    let kinds: BTreeSet<SlotKind> = from_memory
        .vtables
        .iter()
        .flat_map(|v| &v.slots)
        .map(|s| s.kind)
        .collect();
    assert!(kinds.contains(&SlotKind::Foreign), "{kinds:?}");
}

/// The other side of the same rule: a foreign pointer with **no** code
/// after it is where the vtable ends, and the end says so by name —
/// `VTableEnd::Foreign` carries the value, so a consumer can tell "the
/// next table begins here" from "this word was not a pointer at all"
/// (`VTableEnd::NotCode`). Without the distinction a dump's IAT and a
/// dump's zero padding end a run identically.
#[test]
fn a_run_that_ends_at_a_foreign_pointer_says_foreign_not_not_code() {
    let other_base = PREFERRED_BASE_64 + 0x0010_0000;
    let (mut rdata, objects) = chained_typeinfos(1, |_| None);
    let typeinfo = objects[0];
    let vtable_at = (RDATA_RVA as usize + rdata.len()).div_ceil(8) * 8;
    rdata.resize(vtable_at - RDATA_RVA as usize, 0);
    rdata.extend_from_slice(&0u64.to_le_bytes()); // offset_to_top
    rdata.extend_from_slice(&typeinfo.to_le_bytes()); // typeinfo*
    rdata.extend_from_slice(&(PREFERRED_BASE_64 + TEXT_RVA as u64).to_le_bytes());
    // A foreign pointer, then a word that is not code — so the lookahead
    // says "the vtable ended" rather than "a slot was hooked".
    rdata.extend_from_slice(&(other_base + 0x40).to_le_bytes());
    rdata.extend_from_slice(&0u64.to_le_bytes());
    let address_point = PREFERRED_BASE_64 + vtable_at as u64 + 16;
    let file = image_of(rdata);
    let image = PeImage::load(&file).expect("loads");
    let memory = TwoModules {
        image_base: image.base(),
        image: image.image().to_flat(),
        other_base,
        other: vec![0xC3; 0x1000],
    };
    let info = rtti::recover_types_from_memory_with(&memory, image.base(), None, &options())
        .expect("scans");
    let vtable = info.vtable_at(address_point).expect("the vtable");
    eprintln!(
        "ends at foreign: slots {:?}, ended_by {:?}",
        vtable.slots.iter().map(|s| s.kind).collect::<Vec<_>>(),
        vtable.ended_by
    );
    assert_eq!(
        vtable.slots.len(),
        1,
        "the foreign word is the end, not a slot"
    );
    match &vtable.ended_by {
        VTableEnd::Foreign { value, .. } => assert_eq!(*value, other_base + 0x40),
        other => panic!("ended_by {other:?}, expected Foreign naming the value"),
    }
}

// ---------------------------------------------------------------------------
// Task H1: a descriptor name that recurses the demangler past any stack a
// caller has (G6-1, G6-2), reached through the scan itself
// ---------------------------------------------------------------------------

/// The caller's stack for the two image-level cases below: 512 KiB, half a
/// Windows main thread. The worst MSVC name at the name ceiling needs about
/// 41 MiB of stack in a debug build and the worst Itanium one about
/// 3.7 MiB (`rdex::limits::DEMANGLER_STACK_SIZE`); the scan answers because
/// the demangler runs on the stack rdex owns, not this one.
fn scan_on_a_small_stack<T: Send + 'static>(scan: impl FnOnce() -> T + Send + 'static) -> T {
    std::thread::Builder::new()
        .stack_size(512 << 10)
        .spawn(scan)
        .expect("a small-stack thread")
        .join()
        .expect("the scan returned")
}

/// MSVC (G6-1): three `TypeDescriptor`s sharing a vftable — the majority
/// rule takes it as type_info's — one of them named `.?AV?$A@` + `P`… +
/// `M@@`, a class template whose argument is a pointer chain as long as
/// `MAX_RTTI_NAME_LENGTH` lets the name be. The scan reads the name (it is
/// within the ceiling) and demangles it at step 8; before task H1 that
/// recursion killed the process in both builds. Now the scan returns and
/// the descriptor is reported with its raw name.
#[test]
fn an_msvc_descriptor_name_that_recurses_the_demangler_is_scanned_without_dying() {
    use rdex::limits::MAX_RTTI_NAME_LENGTH;
    let deep = format!(
        ".?AV?$A@{}M@@",
        "P".repeat(MAX_RTTI_NAME_LENGTH - ".?AV?$A@M@@".len())
    );
    assert_eq!(deep.len(), MAX_RTTI_NAME_LENGTH);
    let vftable = PREFERRED_BASE_64 + u64::from(RDATA_RVA);
    let mut rdata = vec![0u8; 16];
    let mut descriptors = Vec::new();
    for name in [".?AVA@@", ".?AVB@@", deep.as_str()] {
        while !rdata.len().is_multiple_of(8) {
            rdata.push(0);
        }
        descriptors.push(PREFERRED_BASE_64 + u64::from(RDATA_RVA) + rdata.len() as u64);
        rdata.extend_from_slice(&vftable.to_le_bytes());
        rdata.extend_from_slice(&0u64.to_le_bytes());
        rdata.extend_from_slice(name.as_bytes());
        rdata.push(0);
    }
    let file = image_of(rdata);
    let info = scan_on_a_small_stack(move || {
        let image = PeImage::load(&file).expect("a well-formed PE32+");
        rtti::recover_types_with(&image, None, &options()).expect("scans")
    });
    let hostile = info
        .type_descriptors
        .iter()
        .find(|td| td.va == descriptors[2])
        .unwrap_or_else(|| panic!("the deep descriptor is not reported: {}", info.diagnostics));
    assert_eq!(hostile.raw_name, deep);
    eprintln!(
        "msvc deep descriptor: demangled to {:?} bytes",
        hostile.name.as_ref().map(String::len)
    );
}

/// Itanium (G6-2): a `__si_class_type_info` pair whose derived class is
/// `A<decltype(&&…&g)>` — an expression chain as long as
/// `MAX_RTTI_NAME_LENGTH` lets the name be, the deepest-framed shape
/// measured for `cpp_demangle`. Its own counter refuses the name; before
/// task H1 a debug build overflowed its stack first (at 64 pointers, a far
/// shallower shape). Now the scan returns, the name is refused (`PE0040`),
/// and the raw name stands.
#[test]
fn an_itanium_type_name_that_recurses_the_demangler_is_scanned_without_dying() {
    use rdex::limits::MAX_RTTI_NAME_LENGTH;
    let deep = {
        let fixed = "1AIDtL_Z1gEEE".len();
        let n = (MAX_RTTI_NAME_LENGTH - fixed) / 2;
        format!("1AIDt{}L_Z1gEEE", "ad".repeat(n))
    };
    assert!(deep.len() <= MAX_RTTI_NAME_LENGTH);
    let names = ["1B".to_string(), deep.clone()];
    let name_bytes: usize = names.iter().map(|s| s.len() + 1).sum();
    let objects = (RDATA_RVA as usize + name_bytes).div_ceil(8) * 8;
    let mut rdata = vec![0u8; objects - RDATA_RVA as usize + 2 * 24];
    let mut at = 0usize;
    let mut name_va = Vec::new();
    for name in &names {
        name_va.push(PREFERRED_BASE_64 + u64::from(RDATA_RVA) + at as u64);
        rdata[at..at + name.len()].copy_from_slice(name.as_bytes());
        at += name.len() + 1;
    }
    let object_va = |i: usize| PREFERRED_BASE_64 + objects as u64 + (i * 24) as u64;
    for (i, name) in name_va.iter().enumerate() {
        let start = objects - RDATA_RVA as usize + i * 24;
        rdata[start..start + 8].copy_from_slice(&ABI_SI_VTABLE.to_le_bytes());
        rdata[start + 8..start + 16].copy_from_slice(&name.to_le_bytes());
        // The deep class derives from `B`; `B` is a root.
        let base = if i == 1 { object_va(0) } else { 0 };
        rdata[start + 16..start + 24].copy_from_slice(&base.to_le_bytes());
    }
    let file = image_of(rdata);
    let info = scan_on_a_small_stack(move || {
        let image = PeImage::load(&file).expect("a well-formed PE32+");
        rtti::recover_types_with(&image, None, &options()).expect("scans")
    });
    let hostile = info
        .type_descriptors
        .iter()
        .find(|td| td.va == object_va(1))
        .unwrap_or_else(|| panic!("the deep typeinfo is not reported: {}", info.diagnostics));
    assert_eq!(hostile.raw_name, format!("_ZTS{deep}"));
    assert_eq!(
        hostile.name, None,
        "cpp_demangle's own counter refuses the name"
    );
}
