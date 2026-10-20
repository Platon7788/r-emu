//! MSVC RTTI recovery against the blind fixtures (wave 6 task 6, Step 2,
//! review-protocol seat 2): the four MSVC images of `rtti_fixture` — x64,
//! x86, and the two inconsistent-array images — every `Expected` of each
//! passed **without editing the fixture**, plus the rule-3 injections the
//! brief names and the ones this task added, each quoted red.
//!
//! The adjudications this file follows (the controller's, 2026-09-19):
//! (a) `BaseRef::is_public` carries the BCD bits; (b) `ThroughVbtable`
//! keeps `mdisp` and `resolved = vbtable[vdisp] + mdisp`; the x64
//! descriptor decoy is held to the `type_info` vftable rule on both widths
//! (reading B of the fixture's adjudication 3).

mod pe_fixture;
mod rtti_check;
mod rtti_fixture;

use rdex::pe_image::PeImage;
use std::collections::BTreeSet;

use rdex::rtti::{self, BaseOffset, HierarchyStatus, RttiKind, SlotKind, SymbolSource, VTableEnd};
use rtti_fixture::{ExpectedAbi, Width};

fn msvc_images() -> Vec<rtti_fixture::ExpectedImage> {
    rtti_fixture::all_images()
        .into_iter()
        .filter(|image| image.abi == ExpectedAbi::Msvc)
        .collect()
}

#[test]
fn every_msvc_fixture_expected_is_recovered() {
    let mut total = 0;
    for image in msvc_images() {
        let info = rtti_check::recover(&image);
        let counts = rtti_check::check(&image, &info);
        eprintln!("{}: {counts}", image.name);
        eprintln!("{}: diagnostics:\n{}", image.name, info.diagnostics);
        assert!(info.abi_seen.contains(&rtti::Abi::Msvc));
        assert!(
            !info.diagnostics.by_code("PE0046").is_empty(),
            "the scan summary is always written"
        );
        total += counts.classes;
    }
    // 18 + 18 + 6 + 6.
    assert_eq!(total, 48, "the four images carry 48 classes between them");
}

/// Every vftable name is computed from the RTTI (no PDB here) and equals
/// the linker's; every one ends at the next locator's word or a non-code
/// word, never at the section end.
#[test]
fn vftable_names_are_computed_and_runs_end_at_the_next_header() {
    for image in msvc_images().into_iter().filter(|i| i.degraded.is_empty()) {
        let info = rtti_check::recover(&image);
        for vtable in &info.vtables {
            assert_eq!(
                vtable.symbol_source,
                SymbolSource::Computed,
                "{}: {:#x}",
                image.name,
                vtable.va
            );
            assert!(
                matches!(
                    vtable.ended_by,
                    VTableEnd::NextHeader { .. } | VTableEnd::NotCode { .. }
                ),
                "{}: vtable {:#x} ended by {:?}",
                image.name,
                vtable.va,
                vtable.ended_by
            );
            let demangled = vtable
                .demangled
                .as_deref()
                .expect("every computed name demangles");
            assert!(demangled.contains("`vftable'"), "{demangled}");
        }
        // The qualified names appear only on classes with several vftables.
        let multi = rtti_check::class_of(&image, &info, ".?AVMulti@fx@@");
        let names: Vec<String> = multi
            .vtables
            .iter()
            .map(|id| info.vtable(*id).symbol.clone().unwrap())
            .collect();
        // With back-references, as the linker writes them (the host overruled
        // the fixture's spelling; see rtti_check::argued).
        assert_eq!(
            names,
            ["??_7Multi@fx@@6BBase@1@@", "??_7Multi@fx@@6BIWidget@1@@"]
        );
        let left = rtti_check::class_of(&image, &info, ".?AVLeft@fx@@");
        assert_eq!(
            info.vtable(left.vtables[0]).symbol.as_deref(),
            Some("??_7Left@fx@@6B@")
        );
        assert_eq!(
            info.vtable(left.vtables[0]).demangled.as_deref(),
            Some("const fx::Left::`vftable'")
        );
        let d = rtti_check::class_of(&image, &info, ".?AVD@fx@@");
        let names: Vec<String> = d
            .vtables
            .iter()
            .map(|id| info.vtable(*id).symbol.clone().unwrap())
            .collect();
        assert_eq!(names, ["??_7D@fx@@6BX@1@@", "??_7D@fx@@6BBase@1@@"]);
        assert_eq!(
            info.vtable(d.vtables[0]).demangled.as_deref(),
            Some("const fx::D::`vftable'{for `fx::X'}")
        );
    }
}

/// The hierarchy API: roots, derived, paths (both of them for the diamond
/// and the repeated base), the transitive closure with depths.
#[test]
fn the_hierarchy_answers_the_abi_questions() {
    let image = rtti_fixture::msvc_image(Width::X64);
    let info = rtti_check::recover(&image);
    let h = &info.hierarchy;
    let id = |raw: &str| rtti_check::class_of(&image, &info, raw).id;
    let base = id(".?AVBase@fx@@");
    let diamond = id(".?AVDiamond@fx@@");
    let rep = id(".?AVRep@fx@@");
    let left = id(".?AVLeft@fx@@");
    // Roots: type_info, Base, IWidget, VBase, X, NoVt — every class with no base.
    let roots = h.roots();
    for raw in [
        ".?AVtype_info@@",
        ".?AVBase@fx@@",
        ".?AUIWidget@fx@@",
        ".?AVVBase@fx@@",
        ".?AVX@fx@@",
        ".?AUNoVt@fx@@",
    ] {
        assert!(roots.contains(&id(raw)), "{raw} is a root");
    }
    assert!(!roots.contains(&left));
    // `.H` is not a class, so not a root either.
    assert!(info.class_by_raw_name(".H").is_none());
    // Derived of Base: Single, Multi, Left, Right, Hidden, A2, B2, VB (direct bases only).
    let derived: Vec<&str> = h
        .derived_of(base)
        .iter()
        .map(|c| info.class(*c).raw_name.as_str())
        .collect();
    for raw in [
        ".?AVSingle@fx@@",
        ".?AVMulti@fx@@",
        ".?AVLeft@fx@@",
        ".?AVRight@fx@@",
        ".?AVHidden@fx@@",
        ".?AVA2@fx@@",
        ".?AVB2@fx@@",
        ".?AVVB@fx@@",
    ] {
        assert!(
            derived.contains(&raw),
            "{raw} derives from Base directly; got {derived:?}"
        );
    }
    assert!(
        !derived.contains(&".?AVDiamond@fx@@"),
        "Diamond reaches Base only through Left/Right"
    );
    // Two paths from Diamond to Base (one subobject, two paths) and from Rep to Base (two subobjects).
    let paths = h.paths_to(diamond, base);
    assert_eq!(paths.len(), 2, "{paths:?}");
    let via: Vec<&str> = paths
        .iter()
        .map(|p| info.class(p[0].base).raw_name.as_str())
        .collect();
    assert_eq!(via, [".?AVLeft@fx@@", ".?AVRight@fx@@"]);
    assert!(paths.iter().all(|p| p.len() == 2 && p[1].is_virtual));
    assert_eq!(h.paths_to(rep, base).len(), 2);
    assert_eq!(h.path_to(rep, base).unwrap().len(), 2);
    assert!(h.path_to(base, diamond).is_none());
    assert!(h.is_diamond(diamond) && !h.has_repeated_base(diamond));
    assert!(h.has_repeated_base(rep) && !h.is_diamond(rep));
    // Foreign ids: the try_ lane answers None, paths are empty.
    let foreign = rtti::ClassId(u32::MAX);
    assert!(h.try_bases_of(foreign).is_none());
    assert!(h.try_all_bases(foreign).is_none());
    assert!(h.try_derived_of(foreign).is_none());
    assert!(h.paths_to(foreign, base).is_empty());
    assert!(!h.is_diamond(foreign));
    // all_bases carries depth and complete-object offsets; bases is depth 1.
    let d = id(".?AVD@fx@@");
    let all: Vec<(String, u32, Option<i64>)> = h
        .all_bases(d)
        .iter()
        .map(|b| {
            let resolved = match b.offset {
                BaseOffset::ThroughVbtable {
                    resolved_in_complete_object,
                    ..
                } => resolved_in_complete_object,
                BaseOffset::Fixed { 0: v, .. } => Some(v),
                _ => None,
            };
            (info.class(b.base).raw_name.clone(), b.depth, resolved)
        })
        .collect();
    assert_eq!(
        all,
        [
            (".?AVVB@fx@@".to_string(), 1, Some(16)),
            (".?AVX@fx@@".to_string(), 2, Some(16)),
            (".?AVBase@fx@@".to_string(), 2, Some(32)),
        ]
    );
    assert_eq!(h.bases_of(d).len(), 1);
}

/// The inconsistent images: `Over` and `Inner` degrade by name, the rest
/// of the image is recovered whole.
#[test]
fn an_inconsistent_base_class_array_degrades_by_name_and_nothing_else_suffers() {
    for width in [Width::X64, Width::X86] {
        let image = rtti_fixture::msvc_inconsistent_image(width);
        let info = rtti_check::recover(&image);
        rtti_check::check(&image, &info);
        for raw in [".?AVGood@fx@@", ".?AVA@fx@@", ".?AVB@fx@@"] {
            let class = rtti_check::class_of(&image, &info, raw);
            assert_eq!(
                class.hierarchy_status,
                HierarchyStatus::Complete,
                "{}: {raw}",
                image.name
            );
            assert_eq!(class.vtables.len(), 1);
        }
        for raw in [".?AVOver@fx@@", ".?AVInner@fx@@"] {
            let class = rtti_check::class_of(&image, &info, raw);
            assert_eq!(class.hierarchy_status, HierarchyStatus::Degraded);
            // Its vftable is still a vtable of the class: the locator is valid.
            assert_eq!(
                class.vtables.len(),
                1,
                "{}: {raw} keeps its vftable",
                image.name
            );
            // Its TD, CHD, BCA and BCDs are still nameable objects.
            assert!(
                class
                    .rtti_objects
                    .iter()
                    .any(|o| o.kind == RttiKind::ClassHierarchyDescriptor)
            );
        }
        let reds: Vec<String> = info
            .diagnostics
            .by_code("PE0041")
            .iter()
            .map(|d| d.to_string())
            .collect();
        eprintln!("{}: {}", image.name, reds.join("\n"));
        assert!(
            reds.iter()
                .any(|r| r.contains("numContainedBases 7") && r.contains("numBaseClasses 3"))
        );
        assert!(reds.iter().any(|r| r.contains("claims a subtree of 5")));
    }
}

/// The result is the same with the section fan-out and without it
/// (pinned by running the recovery twice, and by the `--no-default-features`
/// run of this file that the report quotes).
#[test]
fn recovery_is_deterministic() {
    for image in msvc_images() {
        let pe = PeImage::load(&image.file).unwrap();
        let a = rtti::recover_types(&pe, None).unwrap();
        let b = rtti::recover_types(&pe, None).unwrap();
        assert_eq!(a, b, "{}", image.name);
    }
}

/// The MSVC scan tests every word against the span of its descriptor keys
/// before it hashes it (task R39). The words that name the descriptor at
/// either end of that span are inside it: a span test that is off by one
/// at the top (`key >= key_hi`) drops every reference to the highest
/// descriptor, and with it that class's locators.
///
/// The fixture lays its non-class descriptors and the decoy after the
/// classes, and no locator names any of them, so the edge is not asked on
/// the image as built. Here each descriptor above the last class with a
/// vftable has its name unmade (one byte), which leaves that class's
/// descriptor as the highest key, and the class must keep every vftable.
#[test]
fn the_class_whose_descriptor_is_the_highest_key_keeps_its_vftables() {
    for width in [Width::X64, Width::X86] {
        let mut image = rtti_fixture::msvc_image(width);
        let top = image
            .classes
            .iter()
            .filter(|class| !class.vtable_vas.is_empty())
            .max_by_key(|class| class.type_descriptor_va)
            .expect("classes with vftables")
            .clone();
        let decoys = image
            .decoys
            .iter()
            .filter(|d| d.what.starts_with("TypeDescriptor"));
        let above: Vec<u64> = image
            .type_descriptors
            .iter()
            .map(|td| td.va)
            .chain(decoys.map(|d| d.va))
            .filter(|&va| va > top.type_descriptor_va)
            .collect();
        assert!(
            !above.is_empty(),
            "{}: nothing is laid above the last class, so the image as built asks the edge and this test is moot",
            image.name
        );
        for va in above {
            let name = injections::file_offset(&image.file, image.rva(va) + 2 * width.0 as u32);
            assert_eq!(
                image.file[name], b'.',
                "{}: a descriptor's name",
                image.name
            );
            image.file[name] = 0;
        }

        let info = rtti_check::recover(&image);
        let recovered = rtti_check::class_of(&image, &info, &top.raw_name);
        let vas: BTreeSet<u64> = recovered
            .vtables
            .iter()
            .map(|id| info.vtable(*id).va)
            .collect();
        let expected: BTreeSet<u64> = top.vtable_vas.iter().copied().collect();
        assert_eq!(
            vas, expected,
            "{}: `{}`, whose descriptor is the highest key of the span, lost vftables: the span test drops the words at its top",
            image.name, top.raw_name
        );
    }
}

/// Rule 3 — every injection is a byte flipped in the fixture's own image
/// (never in the fixture source), and the recovery must go red on it.
mod injections {
    use super::*;

    pub(super) fn file_offset(file: &[u8], rva: u32) -> usize {
        let pe = u32::from_le_bytes(file[0x3c..0x40].try_into().unwrap()) as usize;
        let sections = u16::from_le_bytes(file[pe + 6..pe + 8].try_into().unwrap()) as usize;
        let optional = u16::from_le_bytes(file[pe + 20..pe + 22].try_into().unwrap()) as usize;
        let table = pe + 24 + optional;
        for index in 0..sections {
            let header = table + index * 40;
            let vsize = u32::from_le_bytes(file[header + 8..header + 12].try_into().unwrap());
            let srva = u32::from_le_bytes(file[header + 12..header + 16].try_into().unwrap());
            let rsize = u32::from_le_bytes(file[header + 16..header + 20].try_into().unwrap());
            let raw = u32::from_le_bytes(file[header + 20..header + 24].try_into().unwrap());
            if rva >= srva && rva < srva + vsize.max(rsize) {
                return (raw + rva - srva) as usize;
            }
        }
        panic!("RVA {rva:#x} in no section");
    }

    fn red_of(image: &rtti_fixture::ExpectedImage) -> String {
        let pe = PeImage::load(&image.file).unwrap();
        let info = rtti::recover_types(&pe, None).unwrap();
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            rtti_check::check(image, &info);
        }));
        match outcome {
            Ok(_) => panic!("{}: the injection was not caught", image.name),
            Err(payload) => payload
                .downcast_ref::<String>()
                .cloned()
                .or_else(|| payload.downcast_ref::<&str>().map(|s| s.to_string()))
                .unwrap_or_default(),
        }
    }

    /// The brief's first injection: a BCA walked as a flat list instead of
    /// pre-order gives every entry depth 1 — simulated by the byte that
    /// makes the tree flat: `Left`'s entry in Diamond's array claiming no
    /// contained bases, which makes Base a direct base of Diamond.
    #[test]
    fn bca_walked_flat_is_red_on_a_two_level_fixture() {
        let mut image = rtti_fixture::msvc_image(Width::X64);
        let diamond = image.class(".?AVDiamond@fx@@");
        let left_bcd = diamond
            .rtti_objects
            .iter()
            .filter(|o| o.kind == rtti_fixture::RttiKind::BaseClassDescriptor)
            .nth(1)
            .unwrap()
            .va;
        let at = file_offset(&image.file, image.rva(left_bcd) + 4);
        image.file[at..at + 4].copy_from_slice(&0u32.to_le_bytes());
        let red = red_of(&image);
        eprintln!("rule 3 (flat BCA): {red}");
        assert!(
            red.contains("depth") || red.contains("direct bases count") || red.contains("degraded"),
            "{red}"
        );
    }

    /// `pdisp` sign not honoured: a virtual base with `pdisp == -1`
    /// treated as through-vbtable — simulated by writing `pdisp = -1` into
    /// Left's Base entry, which must then come out `Fixed`, not
    /// `ThroughVbtable`.
    #[test]
    fn pdisp_minus_one_is_a_fixed_base() {
        let mut image = rtti_fixture::msvc_image(Width::X64);
        let left = image.class(".?AVLeft@fx@@");
        let bcd = left
            .rtti_objects
            .iter()
            .filter(|o| o.kind == rtti_fixture::RttiKind::BaseClassDescriptor)
            .nth(1)
            .unwrap()
            .va;
        let at = file_offset(&image.file, image.rva(bcd) + 12);
        image.file[at..at + 4].copy_from_slice(&(-1i32).to_le_bytes());
        let red = red_of(&image);
        eprintln!("rule 3 (pdisp -1): {red}");
        assert!(
            red.contains("offset Fixed") || red.contains("is_virtual"),
            "{red}"
        );
    }

    /// The x86 scanner applied to an x64 image: simulated by flipping the
    /// x64 COL signature to 0 (what an x86 COL carries) on one locator —
    /// the locator is then refused and its vftable is missing.
    #[test]
    fn a_locator_with_the_other_widths_signature_is_refused() {
        let mut image = rtti_fixture::msvc_image(Width::X64);
        let col = image
            .vtable(image.class(".?AVSingle@fx@@").vtable_vas[0])
            .locator_va;
        let at = file_offset(&image.file, image.rva(col));
        image.file[at..at + 4].copy_from_slice(&0u32.to_le_bytes());
        let red = red_of(&image);
        eprintln!("rule 3 (signature): {red}");
        assert!(
            red.contains("no vtable at")
                || red.contains("vtable address points")
                || red.contains("no CompleteObjectLocator object"),
            "{red}"
        );
    }

    /// `cdOffset` dropped: zeroing Displaced's `cdOffset` must be red on
    /// `constructor_displacement`.
    #[test]
    fn cd_offset_dropped_is_red() {
        let mut image = rtti_fixture::msvc_image(Width::X64);
        let col = image
            .vtable(image.class(".?AVDisplaced@fx@@").vtable_vas[0])
            .locator_va;
        let at = file_offset(&image.file, image.rva(col) + 8);
        image.file[at..at + 4].copy_from_slice(&0u32.to_le_bytes());
        let red = red_of(&image);
        eprintln!("rule 3 (cdOffset): {red}");
        assert!(red.contains("constructor_displacement"), "{red}");
    }

    /// `mdisp` dropped from a through-vbtable entry (the controller's (b)):
    /// zeroing D's Base entry's `mdisp` must be red on `mdisp` or on the
    /// resolved offset.
    #[test]
    fn mdisp_dropped_from_a_virtual_entry_is_red() {
        let mut image = rtti_fixture::msvc_image(Width::X64);
        let d = image.class(".?AVD@fx@@");
        let bcd = d
            .rtti_objects
            .iter()
            .filter(|o| o.kind == rtti_fixture::RttiKind::BaseClassDescriptor)
            .nth(3)
            .unwrap()
            .va;
        let at = file_offset(&image.file, image.rva(bcd) + 8);
        image.file[at..at + 4].copy_from_slice(&0u32.to_le_bytes());
        let red = red_of(&image);
        eprintln!("rule 3 (mdisp): {red}");
        assert!(red.contains("mdisp") || red.contains("resolved"), "{red}");
    }

    /// The private bit dropped from Hidden's Base entry (the controller's
    /// (a)): red on `is_public`.
    #[test]
    fn a_dropped_attribute_bit_is_red() {
        let mut image = rtti_fixture::msvc_image(Width::X86);
        let hidden = image.class(".?AVHidden@fx@@");
        let bcd = hidden
            .rtti_objects
            .iter()
            .filter(|o| o.kind == rtti_fixture::RttiKind::BaseClassDescriptor)
            .nth(1)
            .unwrap()
            .va;
        let at = file_offset(&image.file, image.rva(bcd) + 20);
        image.file[at] &= !0x08;
        let red = red_of(&image);
        eprintln!("rule 3 (attributes): {red}");
        assert!(
            red.contains("is_public") || red.contains("raw_attributes"),
            "{red}"
        );
    }

    /// The `type_info` vftable rule: a descriptor whose `pVFTable` is
    /// changed to another vftable must vanish from the classes (and its
    /// locator with it).
    #[test]
    fn a_descriptor_with_another_vftable_is_not_a_class() {
        let mut image = rtti_fixture::msvc_image(Width::X64);
        let single = image.class(".?AVSingle@fx@@");
        let base_vftable = image.class(".?AVBase@fx@@").vtable_vas[0];
        let at = file_offset(&image.file, image.rva(single.type_descriptor_va));
        image.file[at..at + 8].copy_from_slice(&base_vftable.to_le_bytes());
        let red = red_of(&image);
        eprintln!("rule 3 (pVFTable): {red}");
        assert!(
            red.contains("no type descriptor at") || red.contains("no recovered class"),
            "{red}"
        );
    }

    /// `TypeDescriptor::spare` is the word the CRT writes at run time with
    /// its cached `__type_info` node — zero in a file, a heap pointer in a
    /// dump of a process that has called `type_info::name()`, and the way a
    /// consumer tells the two apart. Review M3 zeroed both read sites and
    /// nothing noticed, because every descriptor in every fixture has a
    /// zero there. So this writes one.
    #[test]
    fn the_spare_word_of_a_type_descriptor_is_carried_not_invented() {
        let mut image = rtti_fixture::msvc_image(Width::X64);
        let base = image.class(".?AVBase@fx@@");
        let (va, other_va) = (
            base.type_descriptor_va,
            image.class(".?AVSingle@fx@@").type_descriptor_va,
        );
        const CACHED: u64 = 0x0000_0234_5678_9AB0; // a heap address, as the CRT leaves
        let at = file_offset(&image.file, image.rva(va) + 8);
        image.file[at..at + 8].copy_from_slice(&CACHED.to_le_bytes());
        let pe = PeImage::load(&image.file).unwrap();
        let info = rtti::recover_types(&pe, None).unwrap();
        let descriptor = info
            .type_descriptors
            .iter()
            .find(|t| t.va == va)
            .expect("a non-zero spare is not a reason to reject a descriptor");
        assert_eq!(
            descriptor.spare, CACHED,
            "the spare word is reported as the bytes hold it"
        );
        // And it is per descriptor, not a constant.
        let other = info
            .type_descriptors
            .iter()
            .find(|t| t.va == other_va)
            .unwrap();
        assert_eq!(other.spare, 0);
        // The class is still recovered whole: `spare != 0` is a fact about
        // the process, not a defect in the image.
        let class = info.class_by_raw_name(".?AVBase@fx@@").unwrap();
        assert_eq!(class.vtables.len(), 1);
        eprintln!(
            "spare: {:#x} carried, sibling {:#x}",
            descriptor.spare, other.spare
        );
    }

    /// Every bit of `RTTIBaseClassDescriptor.attributes` the reader decodes
    /// follows the byte it came from — including the two the blind fixture
    /// never sets, `BCD_PRIVORPROTINCOMPOBJ` (0x04) and `BCD_VBOFCONTOBJ`
    /// (0x10). Review M1: both were filled from the word and compared
    /// nowhere, so re-pointing either mask at another bit was invisible;
    /// the fixture cannot show it because no class in it carries the bits,
    /// so the test sets them in the image and reads the answer back.
    #[test]
    fn every_decoded_bcd_attribute_bit_follows_the_byte() {
        for (bit, name) in [
            (0x04u32, "BCD_PRIVORPROTINCOMPOBJ"),
            (0x10, "BCD_VBOFCONTOBJ"),
        ] {
            let mut image = rtti_fixture::msvc_image(Width::X64);
            // `Multi`'s IWidget base entry — a plain non-virtual base whose
            // attributes are `BCD_HASPCHD` alone in the fixture.
            let multi = image.class(".?AVMulti@fx@@");
            let bcd = multi
                .rtti_objects
                .iter()
                .filter(|o| o.kind == rtti_fixture::RttiKind::BaseClassDescriptor)
                .nth(2)
                .expect("Multi's second base entry")
                .va;
            let at = file_offset(&image.file, image.rva(bcd) + 20);
            let before = u32::from_le_bytes(image.file[at..at + 4].try_into().unwrap());
            assert_eq!(before & bit, 0, "the fixture does not set {name}");
            image.file[at..at + 4].copy_from_slice(&(before | bit).to_le_bytes());
            let pe = PeImage::load(&image.file).unwrap();
            let info = rtti::recover_types(&pe, None).unwrap();
            let class = info.class_by_raw_name(".?AVMulti@fx@@").unwrap();
            let base = &class.bases[1];
            assert_eq!(
                base.raw_attributes,
                before | bit,
                "the raw word carries {name}"
            );
            assert_eq!(
                (
                    base.priv_or_prot_in_complete_object,
                    base.virtual_base_of_contained_object
                ),
                (bit == 0x04, bit == 0x10),
                "{name} ({bit:#x}) set in the byte must set exactly its own field"
            );
            // 0x04 is one of the two bits that make a base non-public.
            assert_eq!(base.is_public, Some(bit != 0x04));
            eprintln!(
                "{name}: raw {:#x} -> priv_or_prot {} vbase_of_contained {}",
                base.raw_attributes,
                base.priv_or_prot_in_complete_object,
                base.virtual_base_of_contained_object
            );
        }
    }

    /// A slot that points **into** a function rather than at its first byte
    /// is `SlotKind::MidFunction`, not `FunctionEntry` — the one structural
    /// fact that separates a vtable slot from a jump-table entry (seat 1,
    /// item 40), which Task 6b builds on.
    ///
    /// Written because rule 3 on this task's own code found the branch
    /// unpinned: replacing `Some(f) if f.begin == rva => FunctionEntry` with
    /// `Some(_) => FunctionEntry` left every test green, since every stub in
    /// the blind fixture is its own `RUNTIME_FUNCTION` and every real
    /// vftable slot is an entry. The injection is here instead: one slot
    /// rewritten to its stub's second byte.
    #[test]
    fn a_slot_pointing_into_a_function_is_mid_function() {
        let mut image = rtti_fixture::msvc_image(Width::X64);
        let vtable = image.vtable(image.class(".?AVBase@fx@@").vtable_vas[0]);
        let (va, first_slot) = (vtable.va, vtable.slots[0]);
        let at = file_offset(&image.file, image.rva(va));
        image.file[at..at + 8].copy_from_slice(&(first_slot + 1).to_le_bytes());
        let pe = PeImage::load(&image.file).unwrap();
        let info = rtti::recover_types(&pe, None).unwrap();
        let recovered = info.vtable_at(va).expect("the vftable is still a vftable");
        assert_eq!(
            recovered.slots[0].kind,
            SlotKind::MidFunction,
            "a slot at {:#x} (one byte into the function at {first_slot:#x}) must be MidFunction",
            recovered.slots[0].va
        );
        assert!(
            recovered.slots[1..]
                .iter()
                .all(|slot| slot.kind == SlotKind::FunctionEntry),
            "every other slot is still a FunctionEntry"
        );
        // And on the unmodified image every slot of every vftable is an entry.
        let clean = rtti_fixture::msvc_image(Width::X64);
        let pe = PeImage::load(&clean.file).unwrap();
        let info = rtti::recover_types(&pe, None).unwrap();
        let kinds: BTreeSet<SlotKind> = info
            .vtables
            .iter()
            .flat_map(|vtable| &vtable.slots)
            .map(|slot| slot.kind)
            .collect();
        assert_eq!(
            kinds,
            BTreeSet::from([SlotKind::FunctionEntry]),
            "{kinds:?}"
        );
    }
}
