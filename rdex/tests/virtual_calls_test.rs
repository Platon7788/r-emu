//! The virtual-call query (task P4 of the C++ class-recovery plan) on real
//! compiler output: the committed class witness (`class_witness/`), whose
//! truth is its PDB's, and the class key's golden bytes.
//!
//! What the witness holds here, beyond the gate's replay of the figures
//! (`class_witness_replay.rs`, which pins the upper-bound mode's counts):
//! each annotated call site, given its static type, is answered with every
//! target the PDB says it can reach, the thunks resolved to their
//! functions; the shapes the facade keeps apart (`_purecall`, an adjustor
//! thunk, a vtordisp thunk, a `__stdcall` adjustor) are told apart on the
//! binaries that have them; and an image built `/GR-` is never answered
//! `Closed`.

mod host_files;

#[path = "class_witness/eval.rs"]
#[allow(dead_code)]
mod eval;

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use eval::{SiteTypes, Truth};
use rdex::evidence::Tier;
use rdex::pe_image::PeImage;
use rdex::virtual_calls::{
    CLASS_KEY_VERSION, ClassKey, Completeness, OpenReason, PersistableClassKey, Receiver, SlotCode,
    SlotRef, VirtualCallIndex, VirtualCallQuery, VirtualSlotKind,
};

fn witness_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("class_witness")
}

struct Witness {
    image: PeImage,
    truth: Truth,
    types: rdex::rtti::TypeInfo,
}

fn witness(config: &'static str) -> Witness {
    let dir = witness_dir();
    let bytes = std::fs::read(dir.join("bin").join(format!("{config}.bin")))
        .unwrap_or_else(|e| panic!("bin/{config}.bin: {e}"));
    let image = PeImage::load(&bytes).unwrap_or_else(|e| panic!("{config}: {e}"));
    let truth = Truth::parse(
        &std::fs::read_to_string(dir.join("truth").join(format!("{config}.tsv")))
            .unwrap_or_else(|e| panic!("truth/{config}.tsv: {e}")),
    )
    .unwrap_or_else(|e| panic!("truth/{config}.tsv: {e}"));
    let types = rdex::rtti::recover_types(&image, None).expect("recover_types");
    Witness {
        image,
        truth,
        types,
    }
}

fn site_types() -> SiteTypes {
    SiteTypes::parse(
        &std::fs::read_to_string(witness_dir().join("site_types.csv")).expect("site_types.csv"),
    )
    .expect("site_types.csv parses")
}

/// A site's receiver as the truth's key spells it (`Shape@cw@@`), handed in
/// as an RTTI name. The kind letter does not enter the key, so `V` serves
/// for a `struct` too.
fn receiver_of(key: &str) -> Receiver {
    Receiver::Class(ClassKey::RttiName(format!(".?AV{key}")))
}

/// The sites of `w` that have a call and a static type, with their answer.
fn answered(
    w: &Witness,
    index: &VirtualCallIndex,
) -> Vec<(
    String,
    eval::TruthSite,
    rdex::virtual_calls::VirtualCallAnswer,
)> {
    let types = site_types();
    let program = w.truth.program().to_string();
    let mut out = Vec::new();
    for site in &w.truth.sites {
        let (Some(_), Some(slot)) = (site.call, site.slot) else {
            continue;
        };
        let Some(key) = types.0.get(&(program.clone(), site.id.clone())) else {
            continue;
        };
        let answer = index.resolve(&VirtualCallQuery::new(
            receiver_of(key),
            SlotRef::Primary { index: slot },
        ));
        out.push((key.clone(), site.clone(), answer));
    }
    out
}

fn rvas(w: &Witness, answer: &rdex::virtual_calls::VirtualCallAnswer) -> BTreeSet<u32> {
    let base = w.image.base();
    answer
        .targets_after_construction()
        .into_iter()
        .filter_map(|t| u32::try_from(t.wrapping_sub(base)).ok())
        .collect()
}

/// Every call site of every pinned `/GR` witness binary, given its static
/// type, is answered with every target the PDB names (containment), each
/// candidate a target the PDB names (exactness), and every candidate
/// `Proven`: RTTI states the whole hierarchy of these programs. Declared
/// the whole program, the executable's answers are `Closed`; the exporting
/// DLL's are open by `ExportedClass` (fix round 1, C1): a module importing
/// its classes may subclass them.
#[test]
fn every_site_of_the_gr_witness_is_answered_exactly_and_closed() {
    for config in [
        "witness-x64-gr-od",
        "witness-x64-gr-o2",
        "witness-x86-gr-o2",
        "exports-x86-gr-o2",
    ] {
        let w = witness(config);
        let index = VirtualCallIndex::builder()
            .module_with_code(&w.types, SlotCode::of_image(&w.image))
            .whole_program()
            .build();
        let sites = answered(&w, &index);
        assert!(!sites.is_empty(), "{config}: no typed site");
        let exports = config.starts_with("exports");
        for (key, site, answer) in &sites {
            let set = rvas(&w, answer);
            assert!(
                site.contained_in(&set),
                "{config} site `{}` ({key}): the answer {set:x?} misses a target of {:x?}",
                site.id,
                site.targets
            );
            assert!(
                site.exactly(&set),
                "{config} site `{}` ({key}): the answer {set:x?} has a target outside {:x?}",
                site.id,
                site.targets
            );
            if exports {
                assert!(
                    answer
                        .completeness
                        .reasons()
                        .iter()
                        .all(|r| matches!(r, OpenReason::ExportedClass { .. })),
                    "{config} site `{}`: {:?}",
                    site.id,
                    answer.completeness
                );
                assert!(!answer.completeness.is_closed());
            } else {
                assert_eq!(
                    answer.completeness,
                    Completeness::Closed,
                    "{config} site `{}`",
                    site.id
                );
            }
            for c in &answer.candidates {
                assert_eq!(c.tier, Tier::Proven, "{config} site `{}`: {c:?}", site.id);
            }
        }
    }
}

/// The shapes the facade keeps apart, on the binaries that have them.
#[test]
fn purecall_adjustor_vtordisp_and_stdcall_thunks_are_told_apart() {
    let types = site_types();
    for config in ["witness-x64-gr-o2", "witness-x86-gr-o2"] {
        let w = witness(config);
        let index = VirtualCallIndex::builder()
            .module_with_code(&w.types, SlotCode::of_image(&w.image))
            .build();
        let resolve = |site: &str| {
            let truth = w
                .truth
                .sites
                .iter()
                .find(|s| s.id == site)
                .unwrap_or_else(|| panic!("{config}: no site `{site}`"));
            let key = &types.0[&("witness".to_string(), site.to_string())];
            index.resolve(&VirtualCallQuery::new(
                receiver_of(key),
                SlotRef::Primary {
                    index: truth.slot.expect("a slot"),
                },
            ))
        };
        // `Shape::area` is pure: Shape's own vftable holds `_purecall`, a
        // candidate with no target, never a missing one.
        let area = resolve("area");
        assert!(
            area.candidates
                .iter()
                .any(|c| c.kind == VirtualSlotKind::PureCall && c.target.is_none()),
            "{config}: {area:#?}"
        );
        // `Writable::write` through Stream: MSVC compiles an override of a
        // secondary base's method against that base's `this`, so Stream's
        // vftable for its Writable subobject holds `Stream::write` itself —
        // a function, not a thunk (measured on this witness's bytes).
        let write = resolve("write");
        let stream: Vec<_> = write
            .candidates
            .iter()
            .filter(|c| !c.abstract_vtable)
            .collect();
        assert_eq!(stream.len(), 1, "{config}: {write:#?}");
        assert_eq!(stream[0].kind, VirtualSlotKind::Function, "{config}");
        // `IUnknownLike::Release` through Widget's second interface
        // (IGadget, one pointer in): an adjustor thunk to `Widget::Release`.
        // On x86 the method is `__stdcall`, and the thunk adjusts the stack
        // argument (`sub dword ptr [esp+4], 4`).
        let release = resolve("release");
        let thunks: Vec<_> = release
            .candidates
            .iter()
            .filter(|c| matches!(c.kind, VirtualSlotKind::AdjustorThunk { .. }))
            .collect();
        assert_eq!(thunks.len(), 1, "{config}: {release:#?}");
        let ptr = if w.types.is_64_bit { 8 } else { 4 };
        assert!(
            matches!(thunks[0].kind, VirtualSlotKind::AdjustorThunk { this_delta, .. } if this_delta == -ptr),
            "{config}: {:?}",
            thunks[0].kind
        );
        assert!(
            thunks[0]
                .proof
                .iter()
                .any(|p| p.rule_id() == "thunk.followed"),
            "{config}: {:?}",
            thunks[0].proof
        );
        let direct: Vec<_> = release
            .candidates
            .iter()
            .filter(|c| c.kind == VirtualSlotKind::Function)
            .collect();
        assert_eq!(direct.len(), 1, "{config}: {release:#?}");
        assert_eq!(
            thunks[0].target, direct[0].target,
            "{config}: the thunk reaches the function the primary slot holds"
        );
        // `Node::kind` through Left, which overrides it and has a
        // user-declared constructor: Left's vftable for its virtual Node
        // holds a vtordisp thunk.
        let kind = resolve("kind");
        assert!(
            kind.candidates
                .iter()
                .any(|c| matches!(c.kind, VirtualSlotKind::VtordispThunk { .. })),
            "{config}: {kind:#?}"
        );
    }
}

/// Without the code the slots are `Undecoded`, never guessed to be
/// functions, and the answer's targets are the slots' values.
#[test]
fn without_code_a_slot_is_undecoded() {
    let w = witness("witness-x64-gr-o2");
    let index = VirtualCallIndex::build(&w.types);
    for (_, _, answer) in answered(&w, &index) {
        for c in &answer.candidates {
            if c.kind != VirtualSlotKind::PureCall {
                assert_eq!(c.kind, VirtualSlotKind::Undecoded, "{c:?}");
                assert_eq!(c.target, Some(c.slot_value));
            }
        }
    }
}

/// An image built `/GR-` states RTTI only for the C++ runtime's classes
/// (`std::exception`, `std::bad_alloc`, `std::bad_array_new_length`,
/// `type_info`): no site is answered `Closed`, and neither is a query about
/// a class it does state, because a class of the program deriving from it
/// would be invisible.
#[test]
fn a_gr_minus_image_is_never_answered_closed() {
    for config in [
        "witness-x86-nogr-od",
        "witness-x86-nogr-o2",
        "witness-x64-nogr-o2",
    ] {
        let w = witness(config);
        let index = VirtualCallIndex::build(&w.types);
        for (key, site, answer) in answered(&w, &index) {
            assert!(
                !answer.completeness.is_closed(),
                "{config} site `{}` ({key}): {answer:?}",
                site.id
            );
        }
        let exception = index.resolve(&VirtualCallQuery::new(
            Receiver::Class(ClassKey::RttiName(".?AVexception@std@@".into())),
            SlotRef::Primary { index: 0 },
        ));
        assert!(!exception.candidates.is_empty(), "{config}: {exception:?}");
        assert!(
            exception
                .completeness
                .reasons()
                .iter()
                .any(|r| matches!(r, OpenReason::NoRtti { .. })),
            "{config}: {exception:?}"
        );
    }
}

/// A module of the process that is not in the index opens every answer,
/// by name (VectRE sign-off, addition 4).
#[test]
fn a_missing_module_opens_every_answer_by_name() {
    let w = witness("witness-x64-gr-o2");
    let index = VirtualCallIndex::builder()
        .module(&w.types)
        .missing_module("Engine.dll")
        .build();
    for (_, _, answer) in answered(&w, &index) {
        let reasons = answer.completeness.reasons();
        assert!(
            reasons.iter().any(|r| matches!(r, OpenReason::MissingModules { names, .. } if names[..] == ["Engine.dll".to_string()])),
            "{answer:?}"
        );
    }
}

/// Two modules of one process: the receiver is found in each, and each
/// candidate names its module.
#[test]
fn build_many_answers_from_every_module() {
    let a = witness("witness-x64-gr-od");
    let b = witness("witness-x64-gr-o2");
    let one = VirtualCallIndex::build(&a.types);
    let two = VirtualCallIndex::build_many(&[&a.types, &b.types]);
    assert_eq!(two.module_count(), 2);
    let q = VirtualCallQuery::new(receiver_of("Shape@cw@@"), SlotRef::Primary { index: 1 });
    let alone = one.resolve(&q);
    let both = two.resolve(&q);
    assert_eq!(both.candidates.len(), 2 * alone.candidates.len());
    assert!(both.candidates.iter().any(|c| c.module == 1));
    // A class id means nothing across modules.
    let by_id = two.resolve(&VirtualCallQuery::new(
        Receiver::Class(ClassKey::Id(rdex::rtti::ClassId(0))),
        SlotRef::Primary { index: 0 },
    ));
    assert!(by_id.candidates.is_empty());
    assert_eq!(
        by_id.completeness.reasons(),
        &[OpenReason::ClassIdAcrossModules, OpenReason::OpenWorld]
    );
}

/// No static type: every vtable with the slot, at most `limit`, open with
/// the total, every candidate `Candidate`.
#[test]
fn an_unknown_receiver_is_bounded_and_open() {
    let w = witness("witness-x64-gr-o2");
    let index = VirtualCallIndex::build(&w.types);
    let all = index.resolve(&VirtualCallQuery::new(
        Receiver::Unknown { limit: usize::MAX },
        SlotRef::Primary { index: 1 },
    ));
    let total = all.candidates.len();
    assert!(total > 3);
    let cut = index.resolve(&VirtualCallQuery::new(
        Receiver::Unknown { limit: 3 },
        SlotRef::Primary { index: 1 },
    ));
    assert_eq!(cut.candidates.len(), 3);
    assert!(
        matches!(
            cut.completeness.reasons(),
            [OpenReason::UnknownReceiver { total: t, truncated: true, .. }, OpenReason::OpenWorld] if *t == total
        ),
        "{:?}",
        cut.completeness
    );
    for c in cut.candidates.iter().chain(&all.candidates) {
        assert_eq!(c.tier, Tier::Candidate);
    }
}

/// The key of every class that is reached both ways — by its RTTI name and
/// through an exported member's class — is the same bytes (VectRE sign-off,
/// addition 1). Each export is demangled once and joined to the classes by
/// display name, so a real image's tens of thousands of exports cost one
/// pass. Returns how many (member, class) pairs it compared.
fn keys_agree(label: &str, image: &PeImage, types: &rdex::rtti::TypeInfo) -> usize {
    let exports = rdex::pe_exports::read_pe_exports(image).expect("exports");
    let mut by_class: std::collections::HashMap<String, Vec<(String, Vec<u8>)>> =
        std::collections::HashMap::new();
    for export in &exports {
        for name in export.names() {
            let key = PersistableClassKey::MangledClass(name.to_string());
            let Ok(member_class) = key.class_name() else {
                continue;
            };
            let bytes = key.key_bytes().expect("the member's class has a key");
            by_class
                .entry(eval::squeeze(&member_class.to_string()))
                .or_default()
                .push((name.to_string(), bytes));
        }
    }
    let mut compared = 0usize;
    for class in &types.classes {
        let Ok(rtti) = PersistableClassKey::RttiName(class.raw_name.clone()).key_bytes() else {
            continue;
        };
        for (name, bytes) in by_class
            .get(&eval::squeeze(&class.name))
            .into_iter()
            .flatten()
        {
            assert_eq!(
                bytes, &rtti,
                "{label}: `{name}` and `{}` name one class and must have one key",
                class.raw_name
            );
            compared += 1;
        }
    }
    compared
}

#[test]
fn rtti_name_and_mangled_member_give_one_key_on_every_witness_class_with_both() {
    let w = witness("exports-x86-gr-o2");
    let compared = keys_agree("exports-x86-gr-o2", &w.image, &w.types);
    assert!(
        compared >= 13,
        "only {compared} (member, class) pairs compared: the exporting witness exports members of 13 classes"
    );
}

/// The same on an x64 build of the exporting witness (unpinned: built by
/// `cargo xtask class-witness` under `target/class-witness/`) and on the
/// host's real `msvcp140.dll` at both widths, a shipped image that both
/// states RTTI and exports its classes' members by name (`mfc140u.dll`
/// exports by ordinal only). A host without them skips by name.
#[test]
fn rtti_name_and_mangled_member_give_one_key_on_x64_and_a_real_image() {
    let built = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("target")
        .join("class-witness")
        .join("exports-x64-gr-o2")
        .join("exports.dll");
    let mut inputs: Vec<(String, PathBuf, usize)> = vec![
        ("exports-x64-gr-o2".into(), built, 13),
        (
            "System32 msvcp140.dll".into(),
            PathBuf::from("C:/Windows/System32/msvcp140.dll"),
            100,
        ),
        (
            "SysWOW64 msvcp140.dll".into(),
            PathBuf::from("C:/Windows/SysWOW64/msvcp140.dll"),
            100,
        ),
    ];
    inputs.retain(|(label, path, _)| {
        let there = path.is_file();
        if !there {
            eprintln!("{label}: not on this host ({}), skipped", path.display());
        }
        there
    });
    for (label, path, floor) in inputs {
        let bytes = crate::host_files::read_or_panic(&path);
        let image = PeImage::load(&bytes).expect("loads");
        let types = rdex::rtti::recover_types(&image, None).expect("types");
        let compared = keys_agree(&label, &image, &types);
        eprintln!("{label}: {compared} (member, class) pairs agree");
        assert!(compared >= floor, "{label}: only {compared} pairs compared");
    }
}

/// The class key's bytes at [`CLASS_KEY_VERSION`] 1, written by hand from
/// the grammar on `PersistableClassKey::key_bytes` before the code ran.
const GOLDEN_CLASS_KEYS: &[(u32, &str, &str)] = &[
    // cw::Rect: two identifiers, no template, no anonymous namespace.
    (
        1,
        ".?AVRect@cw@@",
        "52434c53 01000000 02000000 69 02000000 6377 2d 69 04000000 52656374 2d 00000000",
    ),
    // cw::Box<int>: a template argument, the builtin `H` with no qualifier.
    (
        1,
        ".?AV?$Box@H@cw@@",
        "52434c53 01000000 02000000 69 02000000 6377 2d 69 03000000 426f78 3c 01000000 74 62 01000000 48 00 00000000",
    ),
    // cw::`anonymous namespace'::Impl: the namespace is `n` in the name and
    // its key in the trailer.
    (
        1,
        ".?AVImpl@?A0x1234abcd@cw@@",
        "52434c53 01000000 03000000 69 02000000 6377 2d 6e 69 04000000 496d706c 2d 01000000 0a000000 30783132333461626364",
    ),
];

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn the_class_key_is_its_golden_bytes() {
    assert_eq!(
        CLASS_KEY_VERSION, 1,
        "CLASS_KEY_VERSION moved: every stored class key moves with it; GOLDEN_CLASS_KEYS must hold the new version's bytes"
    );
    for &(version, name, golden) in GOLDEN_CLASS_KEYS {
        assert_eq!(
            version, CLASS_KEY_VERSION,
            "`{name}`: a golden row of another version"
        );
        let key = PersistableClassKey::RttiName(name.to_string())
            .key_bytes()
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(hex(&key), golden.replace(' ', ""), "{name}");
    }
}

/// The same class through the two spellings, and the distinctions the key
/// must keep.
#[test]
fn the_class_key_holds_identity_and_nothing_else() {
    let rtti = |s: &str| {
        PersistableClassKey::RttiName(s.to_string())
            .key_bytes()
            .unwrap_or_else(|e| panic!("{s}: {e}"))
    };
    let member = |s: &str| {
        PersistableClassKey::MangledClass(s.to_string())
            .key_bytes()
            .unwrap_or_else(|e| panic!("{s}: {e}"))
    };
    // One class: the keyword, and a member of any kind.
    assert_eq!(rtti(".?AVRect@cw@@"), rtti(".?AURect@cw@@"));
    assert_eq!(rtti(".?AVRect@cw@@"), member("?area@Rect@cw@@UEBAHXZ"));
    assert_eq!(rtti(".?AVRect@cw@@"), member("??0Rect@cw@@QAE@HHH@Z"));
    assert_eq!(rtti(".?AV?$Box@H@cw@@"), member("?get@?$Box@H@cw@@UEBAHXZ"));
    // Back-references in the member's own context resolve to one structure.
    assert_eq!(
        rtti(".?AV?$Box@VRect@cw@@@cw@@"),
        member("?get@?$Box@VRect@cw@@@cw@@UEBA?AVRect@2@XZ")
    );
    // Distinct classes.
    for (a, b, why) in [
        (".?AVRect@cw@@", ".?AVRect@@", "the namespace"),
        (
            ".?AV?$Box@H@cw@@",
            ".?AV?$Box@N@cw@@",
            "the template argument",
        ),
        (
            ".?AVImpl@?A0x1@cw@@",
            ".?AVImpl@?A0x2@cw@@",
            "two anonymous namespaces",
        ),
        (
            ".?AVImpl@?A0x1@cw@@",
            ".?AVImpl@cw@@",
            "an anonymous namespace",
        ),
    ] {
        assert_ne!(rtti(a), rtti(b), "{why}: `{a}` and `{b}`");
    }
    // What has no key says why.
    assert!(
        PersistableClassKey::RttiName("_ZTSN2ns3FooE".into())
            .key_bytes()
            .is_err()
    );
    assert!(
        PersistableClassKey::MangledClass("?f@@YAXXZ".into())
            .key_bytes()
            .is_err()
    );
    // An index-local id is not persistable.
    assert_eq!(ClassKey::Id(rdex::rtti::ClassId(3)).persistable(), None);
}

/// The shape of what the class key reads: the demangler's structure (the
/// same lines DEMANGLE-SIG's `KEY_SHAPE` digests) and the persistable key
/// itself. A field or variant added changes it; the test then asks whether
/// it joins the key. If it does, it is encoded and `CLASS_KEY_VERSION` goes
/// up (with `GOLDEN_CLASS_KEYS`); if not, it is named under the key's "Left
/// out" list; either way the new shape is pinned here.
const CLASS_KEY_SHAPE: (u32, u64) = (1, 0x8d82_b44d_13a1_cdac);

fn shape_lines(source: &str, out: &mut Vec<String>) {
    let mut inside = false;
    for line in source.lines().map(str::trim_end) {
        if line.starts_with("pub struct ") || line.starts_with("pub enum ") {
            inside = line.ends_with('{');
            out.push(line.to_string());
            continue;
        }
        if line == "}" {
            inside = false;
            continue;
        }
        let t = line.trim_start();
        if inside && !t.is_empty() && !t.starts_with("//") && !t.starts_with("#[") {
            out.push(line.to_string());
        }
    }
}

#[test]
fn a_new_field_is_decided_for_the_class_key() {
    let signature = include_str!("../src/demangle/msvc_signature.rs").replace("\r\n", "\n");
    let types = &signature[..signature
        .find("// ── Building the structure")
        .expect("the section marker")];
    let mut kept = Vec::new();
    shape_lines(types, &mut kept);
    let calls = include_str!("../src/virtual_calls.rs").replace("\r\n", "\n");
    let start = calls
        .find("pub enum PersistableClassKey {")
        .expect("the persistable key");
    let end = start + calls[start..].find("\n}\n").expect("its end") + 3;
    shape_lines(&calls[start..end], &mut kept);
    let shape = kept.join("\n");
    let digest = shape.bytes().fold(0xcbf2_9ce4_8422_2325_u64, |h, b| {
        (h ^ u64::from(b)).wrapping_mul(0x0000_0100_0000_01b3)
    });
    assert_eq!(
        CLASS_KEY_SHAPE,
        (CLASS_KEY_VERSION, digest),
        "the class key's structure moved (a field or variant was added, removed or renamed). Decide whether it joins the class key: if it does, encode it in `PersistableClassKey::key_bytes`, bump CLASS_KEY_VERSION and write the new GOLDEN_CLASS_KEYS; if not, name it under the key's \"Left out\" list. Then pin the new shape here as (CLASS_KEY_VERSION, {digest:#x})."
    );
}

/// Fix round 1, C1: an index is never the whole program unless the caller
/// says so. One image built alone answers every query `Open` with
/// `OpenWorld`, the same candidates as when declared whole; a module added
/// without code exports nothing as far as the index knows.
#[test]
fn one_image_is_an_open_world_until_declared_whole() {
    let w = witness("witness-x64-gr-o2");
    let open = VirtualCallIndex::build(&w.types);
    let whole = VirtualCallIndex::builder()
        .module(&w.types)
        .whole_program()
        .build();
    let types = site_types();
    let mut asked = 0;
    for site in w.truth.sites.iter().filter(|s| s.call.is_some()) {
        let (Some(slot), Some(key)) = (
            site.slot,
            types.0.get(&("witness".to_string(), site.id.clone())),
        ) else {
            continue;
        };
        let q = VirtualCallQuery::new(receiver_of(key), SlotRef::Primary { index: slot });
        let (a, b) = (open.resolve(&q), whole.resolve(&q));
        assert_eq!(a.candidates, b.candidates, "site `{}`", site.id);
        assert_eq!(
            a.completeness.reasons(),
            &[OpenReason::OpenWorld],
            "site `{}`",
            site.id
        );
        assert!(
            b.completeness.is_closed(),
            "site `{}`: {:?}",
            site.id,
            b.completeness
        );
        asked += 1;
    }
    assert_eq!(asked, 13);
}

/// Fix round 1 (minor): a call through a **secondary** vfptr, asked as
/// `SlotRef::AtVfptr`, scored against the PDB truth. For every class of the
/// pinned `/GR` builds that RTTI says nothing derives from and that has a
/// vtable at a non-zero subobject offset, every slot of that vtable asked
/// at that offset answers exactly the slot the truth records there (the
/// slot's own value, a thunk before it is followed).
#[test]
fn a_call_through_a_secondary_vfptr_answers_the_truths_slot() {
    let mut asked = 0usize;
    for config in [
        "witness-x64-gr-od",
        "witness-x64-gr-o2",
        "witness-x86-gr-o2",
    ] {
        let w = witness(config);
        let base = w.image.base();
        let index = VirtualCallIndex::builder()
            .module_with_code(&w.types, SlotCode::of_image(&w.image))
            .whole_program()
            .build();
        for class in &w.types.classes {
            if !w.types.hierarchy.derived_of(class.id).is_empty() {
                continue;
            }
            for vt in class.vtables.iter().map(|v| w.types.vtable(*v)) {
                if vt.subobject_offset <= 0 {
                    continue;
                }
                let rva = u32::try_from(vt.va - base).expect("an rva");
                for i in 0..vt.slots.len() as u32 {
                    let truth: BTreeSet<u32> = w
                        .truth
                        .slots
                        .range((rva, i, 0)..=(rva, i, u32::MAX))
                        .map(|&(_, _, t)| t)
                        .collect();
                    if truth.is_empty() {
                        continue;
                    }
                    let answer = index.resolve(&VirtualCallQuery::new(
                        Receiver::Class(ClassKey::RttiName(class.raw_name.clone())),
                        SlotRef::AtVfptr {
                            vfptr_offset: u32::try_from(vt.subobject_offset).expect("offset"),
                            index: i,
                        },
                    ));
                    let got: BTreeSet<u32> = answer
                        .candidates
                        .iter()
                        .map(|c| u32::try_from(c.slot_value - base).expect("an rva"))
                        .collect();
                    assert_eq!(
                        got, truth,
                        "{config}: {} at vfptr {:#x}, slot {i}",
                        class.name, vt.subobject_offset
                    );
                    assert!(answer.completeness.is_closed(), "{answer:?}");
                    asked += 1;
                }
            }
        }
    }
    // Stream's Writable vftable and Widget's IGadget vftable, at least, at
    // three builds.
    assert!(asked >= 3 * 4, "only {asked} secondary-vfptr slots asked");
    eprintln!("{asked} secondary-vfptr slots answered as the truth records");
}
