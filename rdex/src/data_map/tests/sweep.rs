//! Task K3h-d: the tests the mutation sweep over the K3 lines asked for,
//! each named for what a surviving mutant showed no test asked. The record
//! is `rdex/tests/mutants.recorded`.

use super::*;
use crate::function_map::test_image::{self, CODE, RDATA};

/// A small x64 image: a `ret` and a page of zeros.
fn tiny() -> PeImage {
    test_image::build(
        true,
        &[
            (".text", 0x1000, CODE, vec![0xC3; 16]),
            (".rdata", 0x2000, RDATA, vec![0; 16]),
        ],
        &[],
        0x1000,
    )
}

/// An item of `kind` at `[start, end)` with `proofs` and `children`.
fn item(
    start: u32,
    end: u32,
    kind: ItemKind,
    proofs: Vec<ProofStep>,
    children: Vec<DataItem>,
) -> DataItem {
    DataItem {
        start,
        end,
        extent: ItemExtent::Stated,
        kind,
        name: None,
        tier: Tier::Proven,
        proofs,
        repeated_proofs: Vec::new(),
        contested: Vec::new(),
        children,
        value: ValueOrigin::File,
        current: None,
    }
}

fn pointer() -> ItemKind {
    ItemKind::Pointer {
        target: PointerTarget::Code(0x1000),
    }
}

fn rtti_proof() -> Vec<ProofStep> {
    vec![ProofStep::RttiObject { va: 0x2000 }]
}

/// What was handed in is what the inputs' and the options' `Debug` say:
/// each builder keeps what it is given (a builder that dropped it would
/// build the map from rdex's own readers, the same map on every image a
/// test has, and nothing else would tell).
#[test]
fn the_inputs_and_the_options_say_what_was_handed_in() {
    let image = tiny();
    let types = crate::rtti::recover_types(&image, None).expect("the types of a tiny image");
    let functions = FunctionMap::of(&image, None);
    let tables: Vec<PtrTable> = Vec::new();
    assert_eq!(
        format!("{:?}", DataMapInputs::new()),
        "DataMapInputs { types: false, functions: false, pointer_tables: None }"
    );
    let inputs = DataMapInputs::new()
        .types(&types)
        .functions(&functions)
        .pointer_tables(&tables);
    assert_eq!(
        format!("{inputs:?}"),
        "DataMapInputs { types: true, functions: true, pointer_tables: Some(0) }"
    );
    let options = DataMapOptions::new()
        .emulation_certificates(false)
        .dump_identity("a.dmp", "c0ffee");
    let text = format!("{options:?}");
    assert!(
        text.contains("emulation_certificates: false")
            && text.contains("\"a.dmp\"")
            && text.contains("\"c0ffee\""),
        "{text}"
    );
    assert!(!options.runs_emulation_certificates());
}

/// Task X86-REVIEWFIX (adversarial review Medium 1): the map a data map
/// builds for itself honours the x86 opt-out, keeps the probe, and is the
/// default discovery-on map unless asked.
#[test]
fn the_function_map_a_data_map_builds_honours_the_x86_opt_out() {
    let plain = DataMapOptions::new();
    assert!(plain.x86_discovery() && plain.function_map_options().x86_discovery());
    assert!(format!("{plain:?}").contains("x86_discovery: true"));
    let off = DataMapOptions::new()
        .cancel(crate::cancel::probe_from_flag(std::sync::Arc::new(
            std::sync::atomic::AtomicBool::new(false),
        )))
        .without_x86_discovery();
    let maps = off.function_map_options();
    assert!(!off.x86_discovery() && !maps.x86_discovery());
    assert!(maps.cancel().is_some(), "the probe reaches the map");
    assert!(format!("{off:?}").contains("x86_discovery: false"));
}

/// A map answers the base of the image it maps.
#[test]
fn a_map_answers_its_images_base() {
    let image = tiny();
    let map = data_map(
        &ParsedImage::new(&image),
        &DataMapInputs::new(),
        &DataMapOptions::new(),
    )
    .expect("no probe");
    assert_eq!(map.base(), 0x1_4000_0000);
    assert_eq!(map.base(), image.base());
}

/// A vtable's address point is past its first child only when that child
/// is the RTTI meta word: a pointer, at the vtable's start, proven by an
/// RTTI object. A child that misses any one of the three leaves the
/// address point at the start.
#[test]
fn the_address_point_skips_only_the_rtti_meta_word() {
    let vtable = |children| {
        item(
            0x2000,
            0x2020,
            ItemKind::VTable { class: None },
            Vec::new(),
            children,
        )
    };
    let meta = item(0x2000, 0x2008, pointer(), rtti_proof(), Vec::new());
    assert_eq!(vtable(vec![meta]).address_point(), Some(0x2008));
    // Not at the start.
    let later = item(0x2008, 0x2010, pointer(), rtti_proof(), Vec::new());
    assert_eq!(vtable(vec![later]).address_point(), Some(0x2000));
    // Not a pointer.
    let unknown = item(
        0x2000,
        0x2008,
        ItemKind::Unknown {
            width: Width::NotAccessed,
        },
        rtti_proof(),
        Vec::new(),
    );
    assert_eq!(vtable(vec![unknown]).address_point(), Some(0x2000));
    // No RTTI object behind it.
    let plain = item(0x2000, 0x2008, pointer(), Vec::new(), Vec::new());
    assert_eq!(vtable(vec![plain]).address_point(), Some(0x2000));
    // No child, and not a vtable.
    assert_eq!(vtable(Vec::new()).address_point(), Some(0x2000));
    let meta = item(0x2000, 0x2008, pointer(), rtti_proof(), Vec::new());
    assert_eq!(meta.address_point(), None);
}

/// The C type of every kind that states one.
#[test]
fn each_kind_that_states_a_type_says_it() {
    let text = |kind| {
        item(0x2000, 0x2008, kind, Vec::new(), Vec::new())
            .type_text()
            .map(|t| t.into_owned())
    };
    assert_eq!(text(pointer()).as_deref(), Some("void*"));
    let slot = ItemKind::ImportSlot {
        dll: "KERNEL32.dll".into(),
        import: ImportName::Named("Sleep".into()),
        delay: false,
    };
    assert_eq!(text(slot).as_deref(), Some("void*"));
    let table = ItemKind::PointerTable {
        shape: PointerTableShape::FnSlice,
        slots: 3,
    };
    assert_eq!(text(table).as_deref(), Some("void*[3]"));
    for (header, ty) in [
        (HeaderGlobal::SecurityCookie, "uintptr_t"),
        (HeaderGlobal::TlsIndex, "unsigned long"),
        (HeaderGlobal::GuardCheckIcall, "void*"),
    ] {
        assert_eq!(header.type_text(), ty);
        let global = ItemKind::Global {
            ty: GlobalType::Header(header),
        };
        assert_eq!(text(global).as_deref(), Some(ty));
    }
    assert_eq!(
        text(ItemKind::Unknown {
            width: Width::NotAccessed
        }),
        None
    );
}
