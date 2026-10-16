//! The one comparison of a recovered [`TypeInfo`] against a blind fixture's
//! [`ExpectedImage`] (wave 6 task 6) — shared by the MSVC and Itanium
//! fixture tests so that both ABIs are held to the same reading of
//! `Expected`.
//!
//! Every check names the image, the object and the field, so a red says
//! what disagreed rather than that something did.

#![allow(dead_code)]

use std::collections::BTreeSet;

use rdex::pe_image::PeImage;
use rdex::rtti::{
    self, BaseOffset, BaseRef, ClassId, HierarchyStatus, RttiKind, TypeInfo, TypeKind,
    VTableHeader, VTableKind,
};

use crate::rtti_fixture::{
    ExpectedAbi, ExpectedBase, ExpectedImage, ExpectedOffset, ExpectedVTableKind,
    RttiKind as FxKind, TdKind,
};

/// Recover the image's types through [`PeImage::load`] and [`rtti::recover_types`].
pub fn recover(image: &ExpectedImage) -> TypeInfo {
    let pe = PeImage::load(&image.file).unwrap_or_else(|e| panic!("{}: loads: {e:#}", image.name));
    assert_eq!(pe.base(), image.base, "{}: preferred base", image.name);
    let info = rtti::recover_types(&pe, None)
        .unwrap_or_else(|e| panic!("{}: recover_types: {e:#}", image.name));
    info.validate()
        .unwrap_or_else(|why| panic!("{}: validate: {why}", image.name));
    info
}

/// The recovered class for an expected raw name, or a red naming it.
pub fn class_of<'a>(image: &ExpectedImage, info: &'a TypeInfo, raw_name: &str) -> &'a rtti::Class {
    info.class_by_raw_name(raw_name).unwrap_or_else(|| {
        panic!(
            "{}: no recovered class `{raw_name}`; recovered: {:?}",
            image.name,
            info.classes
                .iter()
                .map(|c| c.raw_name.as_str())
                .collect::<Vec<_>>()
        )
    })
}

fn base_matches(
    image: &ExpectedImage,
    info: &TypeInfo,
    class: &str,
    got: &BaseRef,
    want: &ExpectedBase,
    at: &str,
) {
    let who = format!("{}: `{class}` {at}", image.name);
    let base = info.class(got.base);
    assert_eq!(base.raw_name, want.base_raw_name, "{who}: base");
    match (&got.offset, &want.offset) {
        (BaseOffset::Fixed { 0: g, .. }, ExpectedOffset::Fixed(w)) => {
            assert_eq!(g, w, "{who}: Fixed offset")
        }
        (
            BaseOffset::ThroughVbtable {
                vbtable_offset_in_object,
                index_in_vbtable,
                mdisp,
                resolved_in_complete_object,
                ..
            },
            ExpectedOffset::ThroughVbtable {
                mdisp: w_mdisp,
                pdisp,
                vdisp,
                resolved,
                ..
            },
        ) => {
            assert_eq!(vbtable_offset_in_object, pdisp, "{who}: pdisp");
            assert_eq!(index_in_vbtable, vdisp, "{who}: vdisp");
            assert_eq!(mdisp, w_mdisp, "{who}: mdisp");
            assert_eq!(
                *resolved_in_complete_object,
                Some(*resolved),
                "{who}: resolved_in_complete_object"
            );
        }
        (
            BaseOffset::ThroughVtable {
                vtable_offset,
                resolved_in_complete_object,
                ..
            },
            ExpectedOffset::ItaniumVbaseOffsetInVtable {
                vtable_offset: w_off,
                resolved,
            },
        ) => {
            assert_eq!(vtable_offset, w_off, "{who}: vtable_offset");
            assert_eq!(
                *resolved_in_complete_object,
                Some(*resolved),
                "{who}: resolved"
            );
        }
        (got, want) => panic!("{who}: offset {got:?} against expected {want:?}"),
    }
    assert_eq!(got.is_virtual, want.is_virtual, "{who}: is_virtual");
    assert_eq!(got.is_public, want.is_public, "{who}: is_public");
    assert_eq!(
        got.raw_attributes, want.raw_attributes,
        "{who}: raw_attributes"
    );
    assert_eq!(got.is_ambiguous, want.is_ambiguous, "{who}: is_ambiguous");
    assert_eq!(got.is_visible, want.is_visible, "{who}: is_visible");
    assert_eq!(got.depth, want.depth, "{who}: depth");
    // The two remaining decoded BCD bits, derived from the raw word the
    // fixture already states — `BCD_PRIVORPROTINCOMPOBJ` (0x04) and
    // `BCD_VBOFCONTOBJ` (0x10). Review M1: both were filled from the bytes
    // and compared nowhere, so re-pointing the mask at another bit was a
    // silent mutation. Itanium's `__offset_flags` carries neither, and the
    // reader reports both `false` there.
    let msvc = image.abi == ExpectedAbi::Msvc;
    assert_eq!(
        got.priv_or_prot_in_complete_object,
        msvc && want.raw_attributes & 0x04 != 0,
        "{who}: priv_or_prot_in_complete_object (BCD_PRIVORPROTINCOMPOBJ, raw {:#x})",
        want.raw_attributes
    );
    assert_eq!(
        got.virtual_base_of_contained_object,
        msvc && want.raw_attributes & 0x10 != 0,
        "{who}: virtual_base_of_contained_object (BCD_VBOFCONTOBJ, raw {:#x})",
        want.raw_attributes
    );
}

fn kind_matches(kind: &RttiKind, want: &FxKind) -> bool {
    matches!(
        (kind, want),
        (RttiKind::TypeDescriptor, FxKind::TypeDescriptor)
            | (
                RttiKind::ClassHierarchyDescriptor,
                FxKind::ClassHierarchyDescriptor
            )
            | (RttiKind::BaseClassArray, FxKind::BaseClassArray)
            | (RttiKind::BaseClassDescriptor, FxKind::BaseClassDescriptor)
            | (
                RttiKind::CompleteObjectLocator,
                FxKind::CompleteObjectLocator
            )
            | (RttiKind::TypeName, FxKind::TypeName)
            | (RttiKind::VTableGroup, FxKind::VTableGroup)
            | (RttiKind::ConstructionVTable, FxKind::ConstructionVTable)
            | (RttiKind::Vtt, FxKind::Vtt)
    )
}

/// Every `Expected` of `image` against `info`. Returns the counts it
/// compared, for the printout.
pub fn check(image: &ExpectedImage, info: &TypeInfo) -> Counts {
    let mut counts = Counts::default();
    let name = &image.name;

    // ---- type descriptors, class-like or not ----------------------------
    for want in &image.type_descriptors {
        let got = info
            .type_descriptors
            .iter()
            .find(|t| t.va == want.va)
            .unwrap_or_else(|| {
                panic!(
                    "{name}: no type descriptor at {:#x} (`{}`)",
                    want.va, want.raw_name
                )
            });
        assert_eq!(
            got.raw_name, want.raw_name,
            "{name}: descriptor {:#x} raw name",
            want.va
        );
        assert_eq!(
            got.name.as_deref(),
            Some(want.demangled.as_str()),
            "{name}: `{}` demangled",
            want.raw_name
        );
        let class_like = matches!(want.kind, TdKind::Class | TdKind::Struct);
        match (&got.kind, &want.kind) {
            (TypeKind::Class, TdKind::Class) | (TypeKind::Struct, TdKind::Struct) => {}
            (TypeKind::Builtin, TdKind::Builtin | TdKind::Fundamental) => {}
            (
                TypeKind::Pointer { pointee, .. },
                TdKind::Pointer {
                    pointee: want_pointee,
                },
            ) => {
                let pointee = pointee
                    .and_then(|p| info.try_type_descriptor(p))
                    .unwrap_or_else(|| {
                        panic!("{name}: `{}` has no pointee descriptor", want.raw_name)
                    });
                assert_eq!(
                    &pointee.raw_name, want_pointee,
                    "{name}: `{}` pointee",
                    want.raw_name
                );
            }
            (got, want_kind) => panic!(
                "{name}: `{}` kind {got:?} against {want_kind:?}",
                want.raw_name
            ),
        }
        assert_eq!(
            got.class.is_some(),
            class_like,
            "{name}: `{}` is{} a class",
            want.raw_name,
            if class_like { "" } else { " not" }
        );
        if !class_like {
            assert!(
                info.class_by_raw_name(&want.raw_name).is_none(),
                "{name}: `{}` must not be a Class",
                want.raw_name
            );
        }
        // `TypeDescriptor::spare` — the word the CRT writes at run time with
        // the cached `__type_info` node. In a **file** it is zero, and that
        // is how a consumer tells a dump's descriptor from a file's, so the
        // field is carried; review M3 zeroed both read sites and nothing
        // noticed, because nothing compared it. Itanium typeinfos have no
        // such word and report 0.
        assert_eq!(
            got.spare, 0,
            "{name}: `{}` is read from a file, so its TypeDescriptor's spare word is 0 — a dump of a process that called type_info::name() is where it is not",
            want.raw_name
        );
        counts.type_descriptors += 1;
    }

    // ---- classes --------------------------------------------------------
    let mut expected_class_ids: Vec<ClassId> = Vec::new();
    for want in &image.classes {
        let got = class_of(image, info, &want.raw_name);
        expected_class_ids.push(got.id);
        let who = format!("{name}: `{}`", want.raw_name);
        assert_eq!(got.name, want.demangled, "{who}: demangled");
        assert_eq!(
            got.type_descriptor_va, want.type_descriptor_va,
            "{who}: type_descriptor_va"
        );
        let descriptor = info
            .try_type_descriptor(got.type_descriptor)
            .expect("in range");
        assert_eq!(
            descriptor.va, want.type_descriptor_va,
            "{who}: descriptor id"
        );
        assert_eq!(
            descriptor.class,
            Some(got.id),
            "{who}: descriptor names the class"
        );
        assert_eq!(
            descriptor.symbol, want.symbols.type_descriptor,
            "{who}: descriptor symbol"
        );

        // The transitive list is `all_bases`; `Class::bases` is its
        // depth-1 subset, in order. A class the fixture expects degraded
        // (an array that does not fit its counts) reports what it could
        // read — nothing, here — and its bases are not compared.
        let degraded = image
            .degraded
            .iter()
            .any(|d| d.class_raw_name == want.raw_name);
        // The MSVC fixture lists the transitive array (with depths); the
        // Itanium fixture lists direct bases only, so there `all_bases` is
        // compared on its depth-1 entries and checked to extend `bases`.
        let all_full = info.hierarchy.all_bases(got.id);
        let depth_one: Vec<BaseRef> = all_full.iter().filter(|b| b.depth == 1).cloned().collect();
        assert_eq!(
            depth_one, got.bases,
            "{who}: all_bases' depth-1 entries are the direct bases"
        );
        let all: &[BaseRef] = if degraded {
            &[]
        } else if image.abi == ExpectedAbi::Itanium {
            &depth_one
        } else {
            all_full
        };
        let want_bases: Vec<ExpectedBase> = if degraded {
            Vec::new()
        } else {
            want.bases.clone()
        };
        let want = &crate::rtti_fixture::ExpectedClass {
            bases: want_bases,
            ..want.clone()
        };
        assert_eq!(
            all.len(),
            want.bases.len(),
            "{who}: all_bases count ({:?} against {:?})",
            all.iter()
                .map(|b| (info.class(b.base).raw_name.clone(), b.depth))
                .collect::<Vec<_>>(),
            want.bases
                .iter()
                .map(|b| (b.base_raw_name.clone(), b.depth))
                .collect::<Vec<_>>()
        );
        for (index, (g, w)) in all.iter().zip(&want.bases).enumerate() {
            base_matches(
                image,
                info,
                &want.raw_name,
                g,
                w,
                &format!("all_bases[{index}]"),
            );
            counts.bases += 1;
        }
        let direct_expected: Vec<&ExpectedBase> =
            want.bases.iter().filter(|b| b.depth == 1).collect();
        assert_eq!(
            got.bases.len(),
            direct_expected.len(),
            "{who}: direct bases count"
        );
        for (index, (g, w)) in got.bases.iter().zip(&direct_expected).enumerate() {
            base_matches(
                image,
                info,
                &want.raw_name,
                g,
                w,
                &format!("bases[{index}]"),
            );
        }
        assert_eq!(
            info.hierarchy.bases_of(got.id),
            got.bases.as_slice(),
            "{who}: hierarchy.bases_of"
        );
        assert_eq!(
            got.is_multiple_inheritance, want.is_multiple_inheritance,
            "{who}: is_multiple_inheritance"
        );
        assert_eq!(
            got.is_virtual_inheritance, want.is_virtual_inheritance,
            "{who}: is_virtual_inheritance"
        );
        assert_eq!(got.is_diamond, want.is_diamond, "{who}: is_diamond");
        assert_eq!(
            info.hierarchy.is_diamond(got.id),
            want.is_diamond,
            "{who}: hierarchy.is_diamond"
        );
        assert_eq!(
            got.has_repeated_base, want.is_non_diamond_repeat,
            "{who}: has_repeated_base"
        );
        assert_eq!(
            got.is_ambiguous_hierarchy, want.is_ambiguous_hierarchy,
            "{who}: is_ambiguous_hierarchy"
        );
        if image
            .degraded
            .iter()
            .all(|d| d.class_raw_name != want.raw_name)
        {
            assert_eq!(
                got.hierarchy_status,
                HierarchyStatus::Complete,
                "{who}: hierarchy_status"
            );
        }

        // Every nameable RTTI object.
        for object in &want.rtti_objects {
            let found = got
                .rtti_objects
                .iter()
                .find(|o| o.va == object.va && kind_matches(&o.kind, &object.kind))
                .unwrap_or_else(|| {
                    panic!(
                        "{who}: no {:?} object at {:#x} (`{}`); has {:?}",
                        object.kind,
                        object.va,
                        object.symbol,
                        got.rtti_objects
                            .iter()
                            .map(|o| (o.kind, o.va, o.symbol.clone()))
                            .collect::<Vec<_>>()
                    )
                });
            assert_eq!(
                found.len as usize, object.len,
                "{who}: {:?} at {:#x} len",
                object.kind, object.va
            );
            symbol_matches(
                &format!("{who}: {:?} at {:#x} symbol", object.kind, object.va),
                &found.symbol,
                &object.symbol,
                &mut counts,
            );
            assert_eq!(
                found.class,
                Some(got.id),
                "{who}: {:?} at {:#x} class",
                object.kind,
                object.va
            );
            counts.rtti_objects += 1;
        }

        // The class's vtables: exactly the expected address points.
        let got_vas: BTreeSet<u64> = got.vtables.iter().map(|id| info.vtable(*id).va).collect();
        let want_vas: BTreeSet<u64> = want.vtable_vas.iter().copied().collect();
        assert_eq!(got_vas, want_vas, "{who}: vtable address points");
        counts.classes += 1;
    }
    // Every recovered class is an expected one (no decoy, no `.H`).
    for class in &info.classes {
        assert!(
            image.classes.iter().any(|c| c.raw_name == class.raw_name),
            "{name}: recovered a class the fixture does not expect: `{}` at {:#x}",
            class.raw_name,
            class.type_descriptor_va
        );
    }

    // ---- vtables --------------------------------------------------------
    for want in &image.vtables {
        let got = info
            .vtable_at(want.va)
            .unwrap_or_else(|| panic!("{name}: no vtable at {:#x} (`{}`)", want.va, want.symbol));
        let who = format!("{name}: vtable {:#x} (`{}`)", want.va, want.symbol);
        let class = got.class.map(|c| info.class(c).raw_name.clone());
        assert_eq!(
            class.as_deref(),
            Some(want.class_raw_name.as_str()),
            "{who}: class"
        );
        assert_eq!(
            got.subobject_offset, want.subobject_offset,
            "{who}: subobject_offset"
        );
        assert_eq!(
            got.constructor_displacement, want.constructor_displacement,
            "{who}: constructor_displacement"
        );
        let slots: Vec<u64> = got.slots.iter().map(|s| s.va).collect();
        assert_eq!(
            slots, want.slots,
            "{who}: slots (ended by {:?})",
            got.ended_by
        );
        symbol_matches(
            &format!("{who}: symbol"),
            got.symbol.as_deref().unwrap_or(""),
            &want.symbol,
            &mut counts,
        );
        assert_eq!(got.symbol_va, want.symbol_va, "{who}: symbol_va");
        match &got.header {
            VTableHeader::Msvc(header) => {
                assert_eq!(image.abi, ExpectedAbi::Msvc, "{who}: header ABI");
                assert_eq!(header.col_va, want.locator_va, "{who}: locator");
                assert_eq!(
                    want.header_words, 1,
                    "{who}: an MSVC vftable has one header word"
                );
                let col = info
                    .class(got.class.unwrap())
                    .rtti_objects
                    .iter()
                    .find(|o| o.va == want.locator_va && o.kind == RttiKind::CompleteObjectLocator)
                    .unwrap_or_else(|| {
                        panic!("{who}: the class lists no COL at {:#x}", want.locator_va)
                    });
                symbol_matches(
                    &format!("{who}: locator symbol"),
                    &col.symbol,
                    &want.locator_symbol,
                    &mut counts,
                );
            }
            VTableHeader::Itanium(header) => {
                assert_eq!(image.abi, ExpectedAbi::Itanium, "{who}: header ABI");
                assert_eq!(header.typeinfo_va, want.locator_va, "{who}: typeinfo");
                assert_eq!(
                    -header.offset_to_top, want.subobject_offset,
                    "{who}: offset_to_top"
                );
                assert_eq!(
                    2 + header.vbase_offsets.len() + header.vcall_offsets.len(),
                    want.header_words,
                    "{who}: header words (vbase {:?}, vcall {:?})",
                    header.vbase_offsets,
                    header.vcall_offsets
                );
                let descriptor = info
                    .type_descriptors
                    .iter()
                    .find(|t| t.va == want.locator_va)
                    .unwrap_or_else(|| panic!("{who}: no typeinfo at {:#x}", want.locator_va));
                assert_eq!(
                    descriptor.symbol, want.locator_symbol,
                    "{who}: typeinfo symbol"
                );
            }
            other => panic!("{who}: header {other:?} on a C++ fixture"),
        }
        match &want.kind {
            ExpectedVTableKind::Construction { of_class, in_class } => {
                let VTableKind::Construction {
                    subobject,
                    in_class: got_in,
                    ..
                } = &got.kind
                else {
                    panic!("{who}: kind {:?}, expected Construction", got.kind);
                };
                assert_eq!(
                    &info.class(*subobject).raw_name,
                    of_class,
                    "{who}: construction subobject"
                );
                assert_eq!(
                    &info.class(*got_in).raw_name,
                    in_class,
                    "{who}: construction in_class"
                );
            }
            _ => assert_eq!(got.kind, VTableKind::Complete, "{who}: kind"),
        }
        counts.vtables += 1;
        counts.slots += want.slots.len();
    }
    // Every recovered vtable is an expected one.
    for vtable in &info.vtables {
        assert!(
            image.vtables.iter().any(|v| v.va == vtable.va),
            "{name}: recovered a vtable the fixture does not expect at {:#x} ({:?}, class {:?})",
            vtable.va,
            vtable.symbol,
            vtable.class.map(|c| info.class(c).raw_name.clone())
        );
    }
    assert!(
        info.vtables.windows(2).all(|w| w[0].va < w[1].va),
        "{name}: vtables are sorted by address"
    );
    assert!(
        info.classes
            .windows(2)
            .all(|w| w[0].type_descriptor_va < w[1].type_descriptor_va),
        "{name}: classes are sorted by descriptor address"
    );

    // ---- the VTT ----------------------------------------------------------
    if let Some((va, entries)) = &image.vtt {
        let vtt = info
            .vtts
            .iter()
            .find(|v| v.va == *va)
            .unwrap_or_else(|| panic!("{name}: no VTT at {va:#x}"));
        let got: Vec<u64> = vtt.entries.iter().map(|id| info.vtable(*id).va).collect();
        assert_eq!(&got, entries, "{name}: VTT entries");
        counts.vtts += 1;
    }

    // ---- decoys -----------------------------------------------------------
    for decoy in &image.decoys {
        if !decoy.must_not_report && image.abi == ExpectedAbi::Msvc && image.width.is_64() {
            // The x64 descriptor decoy: adjudicated as reading B (a
            // TypeDescriptor is a type_info object on both widths), so it
            // is held to the same rule as the x86 one.
        }
        assert!(
            info.classes
                .iter()
                .all(|c| c.type_descriptor_va != decoy.va),
            "{name}: decoy at {decoy_va:#x} reported as a class ({what})",
            decoy_va = decoy.va,
            what = decoy.what
        );
        assert!(
            info.type_descriptors.iter().all(|t| t.va != decoy.va),
            "{name}: decoy at {:#x} reported as a type descriptor ({})",
            decoy.va,
            decoy.what
        );
        assert!(
            info.vtables.iter().all(|v| match &v.header {
                VTableHeader::Msvc(h) => h.col_va != decoy.va,
                VTableHeader::Itanium(h) => h.typeinfo_va != decoy.va,
                _ => true,
            }),
            "{name}: decoy at {:#x} named by a reported vtable ({})",
            decoy.va,
            decoy.what
        );
        if let Some(vtable_va) = decoy.vtable_va {
            assert!(
                info.vtable_at(vtable_va).is_none(),
                "{name}: the run at {vtable_va:#x} pointing at decoy {:#x} reported as a vtable ({})",
                decoy.va,
                decoy.what
            );
        }
        counts.decoys += 1;
    }

    // ---- degradations -----------------------------------------------------
    for degradation in &image.degraded {
        let got = class_of(image, info, &degradation.class_raw_name);
        assert_eq!(
            got.hierarchy_status,
            HierarchyStatus::Degraded,
            "{name}: `{}` must be degraded: {}",
            degradation.class_raw_name,
            degradation.reason
        );
        assert!(
            got.bases.is_empty(),
            "{name}: a degraded class reports no bases"
        );
        let named = info
            .diagnostics
            .by_code("PE0041")
            .iter()
            .any(|d| d.message.contains(&degradation.class_raw_name));
        assert!(
            named,
            "{name}: no PE0041 entry names `{}`; diagnostics:\n{}",
            degradation.class_raw_name, info.diagnostics
        );
        counts.degraded += 1;
    }
    counts
}

/// What [`check`] compared.
#[derive(Debug, Default, Clone, Copy)]
pub struct Counts {
    pub classes: usize,
    pub bases: usize,
    pub rtti_objects: usize,
    pub type_descriptors: usize,
    pub vtables: usize,
    pub slots: usize,
    pub vtts: usize,
    pub decoys: usize,
    /// Symbols where the reader's spelling was accepted over the fixture's
    /// under [`argued`].
    pub argued: usize,
    pub degraded: usize,
}

impl std::fmt::Display for Counts {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} classes, {} base entries, {} RTTI objects, {} type descriptors, {} vtables ({} slots), {} VTTs, {} decoys refused, {} degraded by name, {} symbol spellings argued",
            self.classes,
            self.bases,
            self.rtti_objects,
            self.type_descriptors,
            self.vtables,
            self.slots,
            self.vtts,
            self.decoys,
            self.degraded,
            self.argued
        )
    }
}

/// The one place a fixture's stated symbol is **not** taken as written —
/// argued here, in the open, against what this host's compilers wrote
/// into their PDBs (`tests/rtti_host_oracle.rs`), and only for a
/// difference of *spelling* that undecorates to the same text:
///
/// * MSVC writes a qualified name's identifiers as **back-references**
///   after their first appearance: `??_7Multi@fx@@6BIWidget@1@@` (the
///   PDB of `hierarchy.cpp`, cl.exe 19.51), where the fixture states
///   `??_7Multi@fx@@6BIWidget@fx@@@`.
/// * The Itanium ABI writes the second name of `_ZTC<derived><off>_<base>`
///   with the **substitution** the first introduced (§5.1.9):
///   `_ZTCN2fx7DiamondE0_NS_4LeftE` (clang 22's PDB of `itanium_rtti.cpp`
///   carries `_ZTCN12rdex_fixture7DiamondE0_NS_4LeftE`), where the fixture
///   states `_ZTCN2fx7DiamondE0_N2fx4LeftE`.
///
/// Both are the controller's to adjudicate (report §fixture verdicts).
/// Anything else — a different class, a different path, a different
/// offset — is a red as before.
///
/// The gate is the two **literal rewrites** and nothing else: an earlier
/// draft also asked `rdex::demangle::any` whether the two strings meant
/// the same thing, which is the reader judging itself (review L3). The
/// rewrites are stricter — they admit exactly the two spellings named
/// above and no third — and the host comparison that does the judging is
/// `rtti_host_oracle`'s, against the PDB.
fn argued(reader: &str, fixture: &str) -> Option<&'static str> {
    if reader == fixture {
        return None;
    }
    if reader.starts_with("??_") && fixture.starts_with("??_") {
        // The reader's spelling is the fixture's with `fx@@` (the namespace,
        // name 1) written as the back-reference `1@` in the path.
        let unfolded = reader.replace("@1@", "@fx@@");
        if unfolded == fixture {
            return Some("MSVC back-reference in the vfptr path (host: cl.exe 19.51 PDB)");
        }
    }
    if reader.starts_with("_ZTC")
        && fixture.starts_with("_ZTC")
        && reader.replace("_NS_", "_N2fx") == fixture
    {
        return Some(
            "Itanium substitution in the construction-vtable base name, ABI §5.1.9 (host: clang 22 PDB)",
        );
    }
    None
}

/// `reader == fixture`, or an [`argued`] spelling, printed and counted;
/// anything else is a red naming both.
fn symbol_matches(who: &str, reader: &str, fixture: &str, counts: &mut Counts) {
    if reader == fixture {
        return;
    }
    match argued(reader, fixture) {
        Some(why) => {
            eprintln!("ARGUED {who}: reader `{reader}`, fixture `{fixture}` — {why}");
            counts.argued += 1;
        }
        None => panic!("{who}: reader `{reader}`, fixture `{fixture}`"),
    }
}
