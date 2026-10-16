//! Itanium RTTI recovery against the blind fixtures (wave 6 task 6, Step 3,
//! review-protocol seat 2): the four Itanium images of `rtti_fixture` — x64
//! and x86, each with the `__cxxabiv1` vtables statically linked and
//! imported from `libstdc++-6.dll` — every `Expected` of each passed
//! **without editing the fixture**, plus the rule-3 injections the brief
//! names and the ones this task added, each quoted red.
//!
//! The adjudications this file follows (the controller's, 2026-09-19, (d)
//! and (f)): `_ZTV` names the group start; a virtual base's
//! `__offset_flags` is a signed 4-byte `long` read as `i32` with an
//! arithmetic shift; a construction vtable is `Construction` only through
//! the VTT that references it; the x86 MinGW `__ZTV` spellings are
//! accepted.

mod pe_fixture;
mod rtti_check;
mod rtti_fixture;

use rdex::pe_image::PeImage;
use rdex::rtti::{self, BaseOffset, SlotKind, SymbolSource, VTableEnd, VTableHeader, VTableKind};
use rtti_fixture::{ExpectedAbi, Linkage, Width};

fn itanium_images() -> Vec<rtti_fixture::ExpectedImage> {
    rtti_fixture::all_images()
        .into_iter()
        .filter(|image| image.abi == ExpectedAbi::Itanium)
        .collect()
}

#[test]
fn every_itanium_fixture_expected_is_recovered() {
    let mut total = 0;
    for image in itanium_images() {
        let info = rtti_check::recover(&image);
        let counts = rtti_check::check(&image, &info);
        eprintln!("{}: {counts}", image.name);
        eprintln!("{}: diagnostics:\n{}", image.name, info.diagnostics);
        assert!(info.abi_seen.contains(&rtti::Abi::Itanium));
        total += counts.vtables;
    }
    // 28 + 21 + 28 + 21.
    assert_eq!(total, 98, "the four images carry 98 vtables between them");
}

/// The `__cxxabiv1` vtables are resolved by name — export, import (both
/// spellings) or the static chain — and the summary says which.
#[test]
fn the_runtime_vtables_are_resolved_by_name_never_by_field_count() {
    for image in itanium_images() {
        let info = rtti_check::recover(&image);
        let summary = info
            .diagnostics
            .by_code("PE0046")
            .iter()
            .map(|d| d.message.clone())
            .collect::<Vec<_>>()
            .join("\n");
        let how = match image.name.contains("imported") {
            true => "imported from libstdc++-6.dll",
            false => "statically linked (string chain)",
        };
        assert!(summary.contains(how), "{}: {summary}", image.name);
        assert!(
            summary.contains("2 typeinfo-shaped word(s) with an unknown vptr not reported"),
            "{}: the two decoys are counted: {summary}",
            image.name
        );
        // Every abi vtable the fixture names resolves to the address point
        // it names.
        for (name, ap) in &image.cxxabi_vtables {
            let class_like = matches!(
                *name,
                "_ZTVN10__cxxabiv117__class_type_infoE"
                    | "_ZTVN10__cxxabiv120__si_class_type_infoE"
                    | "_ZTVN10__cxxabiv121__vmi_class_type_infoE"
            );
            if class_like {
                assert!(
                    info.type_descriptors.iter().any(|t| t.vftable == *ap),
                    "{}: no typeinfo points at {name} ({ap:#x})",
                    image.name
                );
            }
        }
    }
}

/// Headers, groups and symbols: the prelude words are split into vbase and
/// vcall offsets, `_ZTV` resolves at the group start, every vtable's
/// symbol is computed.
#[test]
fn preludes_groups_and_construction_vtables_are_the_abis() {
    for width in [Width::X64, Width::X86] {
        let image = rtti_fixture::itanium_image(width, Linkage::Static);
        let info = rtti_check::recover(&image);
        let w = width.0 as i64;
        let left = rtti_check::class_of(&image, &info, "_ZTSN2fx4LeftE");
        assert_eq!(
            left.vtables.len(),
            2,
            "{}: Left's own group has two vtables",
            image.name
        );
        let primary = info.vtable(left.vtables[0]);
        let secondary = info.vtable(left.vtables[1]);
        let VTableHeader::Itanium(h) = &primary.header else {
            panic!()
        };
        assert_eq!(h.vbase_offsets, vec![2 * w]);
        assert!(h.vcall_offsets.is_empty());
        assert_eq!(h.offset_to_top, 0);
        let VTableHeader::Itanium(h2) = &secondary.header else {
            panic!()
        };
        assert!(h2.vbase_offsets.is_empty());
        assert_eq!(h2.vcall_offsets, vec![-2 * w, -2 * w]);
        assert_eq!(h2.offset_to_top, -2 * w);
        assert_eq!(h.group_start, h2.group_start);
        assert_eq!(primary.symbol.as_deref(), Some("_ZTVN2fx4LeftE"));
        assert_eq!(secondary.symbol.as_deref(), Some("_ZTVN2fx4LeftE"));
        assert_eq!(primary.symbol_source, SymbolSource::Computed);
        assert_eq!(primary.demangled.as_deref(), Some("vtable for fx::Left"));
        assert_eq!(
            secondary
                .for_base
                .map(|c| info.class(c).raw_name.clone())
                .as_deref(),
            Some("_ZTSN2fx4BaseE")
        );
        // The virtual base: a negative vtable offset, resolved through the
        // primary vtable.
        let base = &left.bases[0];
        assert!(base.is_virtual);
        assert!(
            matches!(
                base.offset,
                BaseOffset::ThroughVtable { vtable_offset, resolved_in_complete_object, .. }
                    if vtable_offset == -3 * w && resolved_in_complete_object == Some(2 * w)
            ),
            "{:?}",
            base.offset
        );
        // Diamond: its VTT lists seven address points; the four construction
        // vtables are Left's and Right's typeinfo but Diamond's objects.
        let diamond = rtti_check::class_of(&image, &info, "_ZTSN2fx7DiamondE");
        assert_eq!(diamond.vtables.len(), 3);
        assert!(
            diamond.is_diamond
                && !diamond.is_virtual_inheritance
                && diamond.is_multiple_inheritance,
            "Diamond has no direct virtual base; its virtual base is Left's and Right's"
        );
        let vtt = info
            .vtts
            .iter()
            .find(|v| v.class == diamond.id)
            .expect("Diamond's VTT");
        assert_eq!(vtt.entries.len(), 7);
        assert_eq!(vtt.symbol, "_ZTTN2fx7DiamondE");
        let construction: Vec<&rtti::VTable> = info
            .vtables
            .iter()
            .filter(|v| matches!(v.kind, VTableKind::Construction { .. }))
            .collect();
        assert_eq!(construction.len(), 4);
        for vtable in &construction {
            let VTableKind::Construction {
                in_class,
                subobject,
                vtt_va,
                ..
            } = &vtable.kind
            else {
                unreachable!()
            };
            assert_eq!(*in_class, diamond.id);
            assert_eq!(*vtt_va, vtt.va);
            assert!(
                !left.vtables.contains(&vtable.id),
                "a construction vtable is not Left's own"
            );
            let sub = &info.class(*subobject).raw_name;
            assert!(sub == "_ZTSN2fx4LeftE" || sub == "_ZTSN2fx5RightE");
            assert!(
                vtable
                    .demangled
                    .as_deref()
                    .unwrap()
                    .starts_with("construction vtable for fx::"),
                "{:?}",
                vtable.demangled
            );
        }
        let names: Vec<&str> = construction
            .iter()
            .map(|v| v.symbol.as_deref().unwrap())
            .collect();
        assert!(names.contains(&"_ZTCN2fx7DiamondE0_NS_4LeftE"), "{names:?}");
        assert!(
            names.contains(&format!("_ZTCN2fx7DiamondE{}_NS_5RightE", 2 * w).as_str()),
            "{names:?}"
        );
        // Diamond's transitive closure: Left, Right direct; Base virtual at
        // 4w through the primary vtable, once.
        let all: Vec<(String, u32, bool)> = info
            .hierarchy
            .all_bases(diamond.id)
            .iter()
            .map(|b| (info.class(b.base).raw_name.clone(), b.depth, b.is_virtual))
            .collect();
        assert_eq!(
            all,
            [
                ("_ZTSN2fx4LeftE".to_string(), 1, false),
                ("_ZTSN2fx4BaseE".to_string(), 2, true),
                ("_ZTSN2fx5RightE".to_string(), 1, false),
                ("_ZTSN2fx4BaseE".to_string(), 2, true),
            ]
        );
        let base_entry = &info.hierarchy.all_bases(diamond.id)[1];
        assert!(
            matches!(
                base_entry.offset,
                BaseOffset::ThroughVtable { vtable_offset, resolved_in_complete_object, .. }
                    if vtable_offset == -3 * w && resolved_in_complete_object == Some(4 * w)
            ),
            "{:?}",
            base_entry.offset
        );
        assert_eq!(
            info.hierarchy
                .paths_to(diamond.id, left.bases[0].base)
                .len(),
            2
        );
        // Hidden: vmi with a non-public base.
        let hidden = rtti_check::class_of(&image, &info, "_ZTSN2fx6HiddenE");
        assert_eq!(hidden.bases[0].is_public, Some(false));
        // Every vtable ends at the next header or a non-code word.
        for vtable in &info.vtables {
            assert!(
                matches!(
                    vtable.ended_by,
                    VTableEnd::NextHeader { .. } | VTableEnd::NotCode { .. }
                ),
                "{}: {:#x} ended by {:?}",
                image.name,
                vtable.va,
                vtable.ended_by
            );
            assert!(
                vtable
                    .slots
                    .iter()
                    .all(|s| matches!(s.kind, SlotKind::FunctionEntry | SlotKind::Code))
            );
        }
        // `int` and `fx::Base*` are type descriptors, not classes.
        let int = info
            .type_descriptors
            .iter()
            .find(|t| t.raw_name == "_ZTSi")
            .expect("_ZTIi");
        assert_eq!(int.symbol, "_ZTIi");
        assert!(int.class.is_none());
    }
}

/// The result is the same run after run (the fan-out is sorted after the
/// join).
#[test]
fn recovery_is_deterministic() {
    for image in itanium_images() {
        let pe = PeImage::load(&image.file).unwrap();
        let a = rtti::recover_types(&pe, None).unwrap();
        let b = rtti::recover_types(&pe, None).unwrap();
        assert_eq!(a, b, "{}", image.name);
    }
}

/// Rule 3.
mod injections {
    use super::*;

    fn file_offset(file: &[u8], rva: u32) -> usize {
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

    /// The brief's injection: `__offset_flags` shifted by 7 instead of 8 —
    /// written into Left's virtual-base entry, the reader (which shifts by
    /// 8) reports a different vtable offset and must be red.
    #[test]
    fn offset_flags_shifted_by_seven_is_red() {
        let mut image = rtti_fixture::itanium_image(Width::X64, Linkage::Static);
        let ti = image.class("_ZTSN2fx4LeftE").type_descriptor_va;
        let at = file_offset(&image.file, image.rva(ti) + 24 + 8);
        let shifted = ((-24i32) << 7) | 3;
        image.file[at..at + 4].copy_from_slice(&shifted.to_le_bytes());
        let red = red_of(&image);
        eprintln!("rule 3 (shift 7): {red}");
        assert!(
            red.contains("vtable_offset") || red.contains("resolved"),
            "{red}"
        );
    }

    /// A logical shift on a negative `__offset_flags` (seat 1, item 19):
    /// simulated by zeroing the sign-carrying high byte, which a logical
    /// reader would not notice and an arithmetic one reports as a
    /// different, positive offset — red either way on `vtable_offset`.
    #[test]
    fn a_logical_shift_on_a_virtual_base_is_red() {
        let mut image = rtti_fixture::itanium_image(Width::X64, Linkage::Static);
        let ti = image.class("_ZTSN2fx4LeftE").type_descriptor_va;
        let at = file_offset(&image.file, image.rva(ti) + 24 + 8);
        let value = i32::from_le_bytes(image.file[at..at + 4].try_into().unwrap());
        let positive = (value as u32) & 0x00FF_FFFF; // what a logical shift of an 8-byte read yields
        image.file[at..at + 4].copy_from_slice(&positive.to_le_bytes());
        let red = red_of(&image);
        eprintln!("rule 3 (logical shift): {red}");
        assert!(
            red.contains("vtable_offset") || red.contains("resolved"),
            "{red}"
        );
    }

    /// The brief's injection: a vptr matched by field count instead of by
    /// the abi vtable it names — the decoy whose vptr is Base's own vtable
    /// must not become a class; here the injection is the converse: making
    /// a real typeinfo's vptr name Base's vtable must make the class vanish.
    #[test]
    fn a_typeinfo_whose_vptr_names_a_user_vtable_is_not_a_typeinfo() {
        let mut image = rtti_fixture::itanium_image(Width::X64, Linkage::Static);
        let single = image.class("_ZTSN2fx6SingleE");
        let base_ap = image.class("_ZTSN2fx4BaseE").vtable_vas[0];
        let at = file_offset(&image.file, image.rva(single.type_descriptor_va));
        image.file[at..at + 8].copy_from_slice(&base_ap.to_le_bytes());
        let red = red_of(&image);
        eprintln!("rule 3 (vptr by shape): {red}");
        assert!(
            red.contains("no type descriptor at") || red.contains("no recovered class"),
            "{red}"
        );
    }

    /// `_ZTV` placed at the address point instead of the group start (the
    /// brief's misreading): the fixture's `symbol_va` is the group start,
    /// so a reader that reports the address point is red — simulated by
    /// checking the two differ on every vtable with a prelude.
    #[test]
    fn the_symbol_is_at_the_group_start_not_the_address_point() {
        let image = rtti_fixture::itanium_image(Width::X64, Linkage::Static);
        let info = rtti_check::recover(&image);
        for vtable in &info.vtables {
            assert!(vtable.symbol_va < vtable.va, "{:#x}", vtable.va);
            let VTableHeader::Itanium(h) = &vtable.header else {
                panic!()
            };
            assert_eq!(vtable.symbol_va, h.group_start);
        }
    }

    /// A construction vtable reported as the base's own: dropping the VTT
    /// (zeroing its first entry) leaves the construction vtables without
    /// a VTT — they must then be `Ambiguous`, never `Complete`, and Left's
    /// `vtables` must not grow by them.
    #[test]
    fn without_a_vtt_a_construction_vtable_is_ambiguous_never_complete() {
        let mut image = rtti_fixture::itanium_image(Width::X64, Linkage::Static);
        let (vtt_va, _) = image.vtt.clone().unwrap();
        let at = file_offset(&image.file, image.rva(vtt_va));
        image.file[at..at + 8].copy_from_slice(&0u64.to_le_bytes());
        let pe = PeImage::load(&image.file).unwrap();
        let info = rtti::recover_types(&pe, None).unwrap();
        let left = info.class_by_raw_name("_ZTSN2fx4LeftE").unwrap();
        let kinds: Vec<&VTableKind> = info
            .vtables
            .iter()
            .filter(|v| v.class == Some(left.id))
            .map(|v| &v.kind)
            .collect();
        assert_eq!(kinds.len(), 4);
        assert!(
            kinds.iter().all(|k| **k == VTableKind::Ambiguous),
            "{kinds:?}"
        );
        assert!(info.vtts.is_empty());
        assert!(!info.diagnostics.by_code("PE0045").is_empty());
        eprintln!("rule 3 (no VTT): {}", info.diagnostics.by_code("PE0045")[0]);
        let red = red_of(&image);
        eprintln!("rule 3 (no VTT, fixture): {red}");
    }
}
