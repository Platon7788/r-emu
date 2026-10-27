//! The .NET metadata reader held to the C# source it was compiled from —
//! wave 6 task 12, oracle 1 of 2 (the host's own reader is
//! `clr_metadata_host_oracle.rs`).
//!
//! * The fixture's list ([`clr_fixture::FIXTURE_TYPES`]) is held to
//!   `fixture.cs` itself: every name it lists is spelled there, every type
//!   the source declares is listed.
//! * Every variant of the compiled fixture reads to exactly that list — with
//!   nesting, arity and generic parameters — plus the generated filler, and
//!   nothing else.
//! * The column widths cross where ECMA-335 says, per variant, as numbers
//!   derived here from the standard's rule and not from the reader.
//! * Every refusal is reached by a mutation of the fixture's bytes (or of a
//!   synthetic root), with its variant and its registry code.
//! * The function map reads a managed image as its methods.
//!
//! `RDEX_REQUIRE_CLR_ORACLE=1` turns "no `csc.exe` here" into a failure.

mod clr_fixture;
mod host_files;

/// This file's strict-mode variable — one gate for the task's two files, as
/// `RDEX_REQUIRE_APISET_ORACLE` is for its two.
const REQUIRE_CLR_ORACLE: &str = "RDEX_REQUIRE_CLR_ORACLE";

use std::collections::BTreeSet;

use clr_fixture::{
    FIXTURE_NAMESPACES, FIXTURE_TYPES, Synthetic, Variant, file_offset, locate, put16, put32,
};
use rdex::clr_metadata::{
    ClrMetadataError, IlBodyError, ManagedImage, Token, read_clr_metadata, read_managed_image,
    table,
};
use rdex::function_map::{Evidence, FunctionCode, FunctionMap, Name, NameSource};

fn built(variant: Variant) -> Option<clr_fixture::Built> {
    match clr_fixture::build(variant) {
        Ok(built) => Some(built),
        Err(skip) => {
            skip.require(REQUIRE_CLR_ORACLE);
            None
        }
    }
}

fn read(bytes: &[u8]) -> ManagedImage {
    read_managed_image(bytes)
        .unwrap_or_else(|error| panic!("the fixture was refused: {error}"))
        .expect("the fixture is a managed image")
}

// ---------------------------------------------------------------------------
// The list, held to the source
// ---------------------------------------------------------------------------

#[test]
fn the_fixture_list_is_what_the_source_spells() {
    let source = clr_fixture::fixture_source();
    for ty in FIXTURE_TYPES {
        assert_eq!(
            ty.methods.len(),
            ty.spelled.len(),
            "{}: one spelling per method",
            ty.full_name
        );
        for spelled in ty.spelled {
            assert!(
                source.contains(spelled),
                "{}: `{spelled}` is not in fixture.cs",
                ty.full_name
            );
        }
    }
    for namespace in FIXTURE_NAMESPACES {
        assert!(
            source.contains(&format!("namespace {namespace}\n")),
            "namespace {namespace} is not declared in fixture.cs"
        );
    }
    // The other direction: every type the source declares is listed. A
    // declaration is `class`, `struct`, `interface` or `enum` followed by
    // its name (the metadata name drops the generic parameter list and adds
    // the arity).
    let listed: BTreeSet<&str> = FIXTURE_TYPES
        .iter()
        .map(|t| t.name.split('`').next().unwrap_or(t.name))
        .collect();
    let mut declared = BTreeSet::new();
    let words: Vec<&str> = source
        .lines()
        .filter(|line| !line.trim_start().starts_with("//"))
        .flat_map(|line| line.split(|c: char| !(c.is_alphanumeric() || c == '_')))
        .filter(|w| !w.is_empty())
        .collect();
    for (at, pair) in words.windows(2).enumerate() {
        // `where T : struct` is a constraint, not a declaration.
        let constraint = at >= 2 && words[at - 2] == "where";
        if !constraint && matches!(pair[0], "class" | "struct" | "interface" | "enum") {
            declared.insert(pair[1]);
        }
    }
    let listed_declared: BTreeSet<&str> = listed
        .iter()
        .copied()
        .filter(|n| *n != "<Module>")
        .collect();
    assert_eq!(
        declared, listed_declared,
        "the types fixture.cs declares and the types FIXTURE_TYPES lists differ"
    );
}

// ---------------------------------------------------------------------------
// Every variant reads to the source's names and nothing else
// ---------------------------------------------------------------------------

/// `(full name, namespace, name, generic parameters, methods)` of a type.
type Shape = (String, String, String, Vec<String>, Vec<String>);

fn expected(variant: Variant) -> Vec<Shape> {
    let mut out: Vec<Shape> = FIXTURE_TYPES
        .iter()
        .map(|t| {
            (
                t.full_name.to_string(),
                t.namespace.to_string(),
                t.name.to_string(),
                t.generic_params.iter().map(|s| s.to_string()).collect(),
                t.methods.iter().map(|s| s.to_string()).collect(),
            )
        })
        .collect();
    for index in 0..variant.filler() {
        let (ty, method, _) = clr_fixture::filler_names(index);
        out.push((
            format!("{}.{ty}", clr_fixture::FILLER_NAMESPACE),
            clr_fixture::FILLER_NAMESPACE.to_string(),
            ty,
            Vec::new(),
            vec![".ctor".to_string(), method],
        ));
    }
    out.sort();
    out
}

fn actual(image: &ManagedImage) -> Vec<Shape> {
    let mut out: Vec<Shape> = image
        .types
        .iter()
        .map(|t| {
            (
                t.full_name.clone(),
                t.namespace.clone(),
                t.name.clone(),
                t.generic_params.iter().map(|g| g.name.clone()).collect(),
                t.methods.iter().map(|m| m.name.clone()).collect(),
            )
        })
        .collect();
    out.sort();
    out
}

fn method<'a>(image: &'a ManagedImage, ty: &str, name: &str) -> &'a rdex::ManagedMethod {
    image
        .methods()
        .find(|(t, m)| t.full_name == ty && m.name == name)
        .map(|(_, m)| m)
        .unwrap_or_else(|| panic!("no method {ty}::{name}"))
}

#[test]
fn every_variant_holds_the_sources_names_and_nothing_else() {
    for variant in Variant::ALL {
        let Some(built) = built(variant) else {
            return;
        };
        let image = read(&built.bytes());
        let (want, got) = (expected(variant), actual(&image));
        if want != got {
            let want_set: BTreeSet<_> = want.iter().collect();
            let got_set: BTreeSet<_> = got.iter().collect();
            panic!(
                "{variant:?}: the types rdex read are not the source's.\nmissing: {:#?}\nextra: {:#?}",
                want_set.difference(&got_set).take(10).collect::<Vec<_>>(),
                got_set.difference(&want_set).take(10).collect::<Vec<_>>()
            );
        }
        // Namespaces: the source's and the filler's, nothing else.
        let namespaces: BTreeSet<&str> = image
            .types
            .iter()
            .map(|t| t.namespace.as_str())
            .filter(|n| !n.is_empty())
            .collect();
        let mut want_namespaces: BTreeSet<&str> = FIXTURE_NAMESPACES.iter().copied().collect();
        if variant.filler() > 0 {
            want_namespaces.insert(clr_fixture::FILLER_NAMESPACE);
        }
        assert_eq!(namespaces, want_namespaces, "{variant:?}");

        // The entry point is `Main`.
        let main = method(
            &image,
            clr_fixture::ENTRY_POINT.0,
            clr_fixture::ENTRY_POINT.1,
        );
        assert_eq!(image.entry_point, Some(main.token), "{variant:?}");
        assert_eq!(image.native_entry_point, None);

        // Bodies: a method the source gives a body has an RVA and an IL
        // header; the P/Invoke, the abstract method and the interface
        // methods have none.
        let pinvoke = method(&image, clr_fixture::PINVOKE.0, clr_fixture::PINVOKE.1);
        assert_eq!(pinvoke.rva, None, "a P/Invoke has no body");
        assert!(pinvoke.flags & 0x2000 != 0, "PinvokeImpl is set");
        for (ty, name) in [
            ("Rdex.Fixture.Shape`1", "Measure"),
            ("Rdex.Fixture.IShape", "Area"),
            ("Rdex.Fixture.IScalable", "Scale"),
        ] {
            let m = method(&image, ty, name);
            assert_eq!(m.rva, None, "{ty}::{name} is abstract");
            assert!(m.flags & 0x0400 != 0, "{ty}::{name}: Abstract is set");
        }
        for (ty, m) in image.methods() {
            let bodiless = m.flags & 0x0400 != 0 || m.flags & 0x2000 != 0;
            assert_eq!(
                m.rva.is_some(),
                !bodiless,
                "{}::{} has an RVA exactly when the source gives it a body",
                ty.full_name,
                m.name
            );
            assert_eq!(m.il_body.is_some(), m.rva.is_some());
            assert!(
                !matches!(m.il_body, Some(Err(_))),
                "{}::{}: every body of a clean build reads",
                ty.full_name,
                m.name
            );
        }
        // The explicit interface implementation is private and named by its
        // interface.
        let explicit = method(
            &image,
            "Rdex.Fixture.Circle",
            "Rdex.Fixture.IScalable.Scale",
        );
        assert_eq!(explicit.flags & 0x0007, 0x0001, "Private");
        // The generic method's own parameter.
        let convert = method(&image, "Rdex.Fixture.Shape`1", "Convert");
        let names: Vec<&str> = convert
            .generic_params
            .iter()
            .map(|g| g.name.as_str())
            .collect();
        assert_eq!(names, ["TOut"]);
        // Parameters by name, the source's.
        let put = method(&image, "Rdex.Fixture.Box`2", "Put");
        let names: Vec<&str> = put.params.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(names, ["key", "value"]);
        // Nesting: `Step` is inside `Builder`, inside `Circle`.
        let by_name = |full: &str| {
            image
                .types
                .iter()
                .find(|t| t.full_name == full)
                .unwrap_or_else(|| panic!("no type {full}"))
        };
        let step = by_name("Rdex.Fixture.Circle+Builder+Step");
        let builder = by_name("Rdex.Fixture.Circle+Builder");
        let circle = by_name("Rdex.Fixture.Circle");
        assert_eq!(step.enclosing, Some(builder.token));
        assert_eq!(builder.enclosing, Some(circle.token));
        assert_eq!(circle.enclosing, None);
        assert_eq!(image.type_def(builder.token), Some(builder));
        // The assembly and what it references.
        let assembly = image.assembly.as_ref().expect("an assembly manifest");
        assert_eq!(assembly.name, "fixture");
        assert_eq!(assembly.version.to_string(), "1.2.3.4");
        assert!(image.assembly_refs.iter().any(|r| r.name == "mscorlib"));
        // `[Note]` on `Circle` and on every filler type.
        let note_ctor = method(&image, "Rdex.Fixture.NoteAttribute", ".ctor").token;
        let noted = image
            .custom_attributes
            .iter()
            .filter(|a| a.constructor == note_ctor)
            .count();
        assert_eq!(noted, 1 + variant.filler(), "{variant:?}");
        assert!(image.diagnostics.entries.is_empty(), "every name is UTF-8");
        assert_eq!(image.module.name, "fixture.exe");
    }
}

// ---------------------------------------------------------------------------
// The widths, from the standard
// ---------------------------------------------------------------------------

/// Row sizes derived here from ECMA-335 II.22/II.24.2.6, per variant, and
/// the facts that make them so — not from the reader.
#[test]
fn the_column_widths_cross_where_the_standard_says() {
    for variant in Variant::ALL {
        let Some(built) = built(variant) else {
            return;
        };
        let image = read(&built.bytes());
        let rows = |t: u8| image.rows(t);
        let size = |t: u8| image.tables[usize::from(t)].row_size;
        let strings_wide = image.heap_sizes & 0x01 != 0;
        let guid_wide = image.heap_sizes & 0x02 != 0;
        let blob_wide = image.heap_sizes & 0x04 != 0;
        assert!(!guid_wide, "{variant:?}: one GUID never widens its heap");
        // The facts each variant was built to have.
        match variant {
            Variant::Small | Variant::SmallX64 => {
                assert!(!strings_wide && !blob_wide, "{variant:?}");
                assert!(rows(table::METHOD_DEF) < 2048);
            }
            Variant::Large => {
                assert!(strings_wide && blob_wide, "the filler crosses 64 KiB");
                assert!(image.heap_bytes.strings > 0xFFFF && image.heap_bytes.blob > 0xFFFF);
                assert!((2048..8192).contains(&rows(table::METHOD_DEF)));
                assert!(rows(table::TYPE_DEF) < 8192);
            }
            Variant::Huge => {
                assert!(strings_wide && blob_wide);
                assert!(rows(table::METHOD_DEF) >= 65536);
                assert!(rows(table::TYPE_DEF) >= 16384);
                assert!(rows(table::PARAM) < 65536 && rows(table::FIELD) < 65536);
            }
        }
        // The rule, written out: a heap index is 4 bytes when its bit is
        // set; a simple index when the table has 2^16 rows; a coded index
        // when its largest table has 2^(16 - tag bits) rows.
        let heap = |wide: bool| if wide { 4 } else { 2 };
        let simple = |t: u8| if rows(t) >= 1 << 16 { 4 } else { 2 };
        let coded = |tables: &[u8], bits: u32| {
            let largest = tables.iter().map(|&t| rows(t)).max().unwrap_or(0);
            if largest >= 1 << (16 - bits) { 4 } else { 2 }
        };
        use table as t;
        let type_def_or_ref = coded(&[t::TYPE_DEF, t::TYPE_REF, t::TYPE_SPEC], 2);
        let has_custom_attribute = coded(
            &[
                t::METHOD_DEF,
                t::FIELD,
                t::TYPE_REF,
                t::TYPE_DEF,
                t::PARAM,
                t::INTERFACE_IMPL,
                t::MEMBER_REF,
                t::MODULE,
                t::DECL_SECURITY,
                t::PROPERTY,
                t::EVENT,
                t::STAND_ALONE_SIG,
                t::MODULE_REF,
                t::TYPE_SPEC,
                t::ASSEMBLY,
                t::ASSEMBLY_REF,
                t::FILE,
                t::EXPORTED_TYPE,
                t::MANIFEST_RESOURCE,
                t::GENERIC_PARAM,
                t::GENERIC_PARAM_CONSTRAINT,
                t::METHOD_SPEC,
            ],
            5,
        );
        let custom_attribute_type = coded(&[t::METHOD_DEF, t::MEMBER_REF], 3);
        let str_ = heap(strings_wide);
        let blob = heap(blob_wide);
        assert_eq!(
            size(t::TYPE_DEF),
            4 + str_ + str_ + type_def_or_ref + simple(t::FIELD) + simple(t::METHOD_DEF),
            "{variant:?} TypeDef"
        );
        assert_eq!(
            size(t::METHOD_DEF),
            4 + 2 + 2 + str_ + blob + simple(t::PARAM),
            "{variant:?} MethodDef"
        );
        assert_eq!(
            size(t::CUSTOM_ATTRIBUTE),
            has_custom_attribute + custom_attribute_type + blob,
            "{variant:?} CustomAttribute"
        );
        // And the numbers they come to, so a wrong rule above cannot agree
        // with a wrong reader.
        let (type_def, method_def, attribute) = match variant {
            Variant::Small | Variant::SmallX64 => (14, 14, 6),
            Variant::Large => (18, 18, 10),
            Variant::Huge => (22, 18, 12),
        };
        assert_eq!(
            (
                size(t::TYPE_DEF),
                size(t::METHOD_DEF),
                size(t::CUSTOM_ATTRIBUTE)
            ),
            (type_def, method_def, attribute),
            "{variant:?}"
        );
    }
}

// ---------------------------------------------------------------------------
// Refusals, each reached
// ---------------------------------------------------------------------------

/// Mutate a copy of `clean` and read it: the refusal.
fn refusal(clean: &[u8], mutate: impl FnOnce(&mut Vec<u8>)) -> ClrMetadataError {
    let mut bytes = clean.to_vec();
    mutate(&mut bytes);
    match read_managed_image(&bytes) {
        Err(error) => error,
        Ok(image) => panic!(
            "the mutation was read, not refused ({} types)",
            image.map_or(0, |i| i.types.len())
        ),
    }
}

macro_rules! refused {
    ($clean:expr, $code:expr, $pattern:pat, $mutate:expr) => {{
        let error = refusal($clean, $mutate);
        assert!(
            matches!(error, $pattern),
            "expected {}, got {error:?}",
            stringify!($pattern)
        );
        assert_eq!(error.code(), $code, "{error}");
        // Every refusal is one sentence a person can read, naming what.
        let text = error.to_string();
        assert!(!text.is_empty() && !text.contains('\n'), "{text}");
    }};
}

const MALFORMED: &str = "PE0100";
const CEILING: &str = "PE0101";
const UNSUPPORTED: &str = "PE0102";

#[test]
fn every_refusal_is_reached_on_a_mutated_fixture_and_named() {
    let Some(small) = built(Variant::Small) else {
        return;
    };
    let clean = small.bytes();
    let image = read(&clean);
    let at = locate(&clean);
    let root = at.root;
    let (tables_header, tables, _) = at.stream("#~");
    let (strings_header, _, _) = at.stream("#Strings");
    let (_, blob, _) = at.stream("#Blob");
    let (guid_header, _, _) = at.stream("#GUID");
    let (us_header, _, _) = at.stream("#US");
    use ClrMetadataError as E;
    use table as t;

    // The root.
    refused!(&clean, MALFORMED, E::BadSignature { .. }, |b| b[root] =
        b'X');
    refused!(&clean, MALFORMED, E::MetadataNotInFile { .. }, |b| put32(
        b,
        at.clr_header + 12,
        0x7FFF_FFFF
    ));
    refused!(&clean, MALFORMED, E::RootTruncated { .. }, |b| put32(
        b,
        at.clr_header + 12,
        8
    ));
    refused!(&clean, CEILING, E::VersionTooLong { length: 0x1000 }, |b| {
        put32(b, root + 12, 0x1000)
    });
    let version_length = u32::from_le_bytes(clean[root + 12..root + 16].try_into().unwrap());
    let count_at = root + 16 + version_length as usize + 2;
    refused!(&clean, CEILING, E::TooManyStreams { count: 17 }, |b| put16(
        b, count_at, 17
    ));
    refused!(
        &clean,
        MALFORMED,
        E::StreamNameUnterminated { index: 0 },
        |b| { b[tables_header + 8..tables_header + 40].fill(b'X') }
    );
    refused!(&clean, MALFORMED, E::StreamOutsideMetadata { .. }, |b| {
        put32(b, strings_header + 4, 0x7FFF_0000)
    });
    // `#GUID\0\0\0` and `#Blob\0\0\0` fill the same eight-byte slot.
    refused!(&clean, MALFORMED, E::DuplicateStream { .. }, |b| b
        [guid_header + 8..guid_header + 13]
        .copy_from_slice(b"#Blob"));
    refused!(&clean, UNSUPPORTED, E::JtdStream, |b| b
        [guid_header + 8..guid_header + 13]
        .copy_from_slice(b"#JTD\0"));
    refused!(&clean, MALFORMED, E::NoTableStream, |b| b
        [tables_header + 9] =
        b'X');
    // `#US\0` and `#-\0\0` fill the same four-byte slot.
    refused!(&clean, MALFORMED, E::BothTableStreams, |b| b
        [us_header + 8..us_header + 12]
        .copy_from_slice(b"#-\0\0"));
    refused!(
        &clean,
        MALFORMED,
        E::TableStreamTruncated { .. },
        |b| put32(b, tables_header + 4, 10)
    );

    // The table stream's header: `Valid` at 8, the row counts from 24 in
    // table order.
    let valid = u64::from_le_bytes(clean[tables + 8..tables + 16].try_into().unwrap());
    let count_of = |number: u8| {
        let index = (0..number).filter(|n| valid & (1 << n) != 0).count();
        tables + 24 + 4 * index
    };
    refused!(&clean, UNSUPPORTED, E::UnknownTable { table: 0x30 }, |b| {
        put32(b, tables + 12, ((valid >> 32) as u32) | (1 << (0x30 - 32)))
    });
    refused!(
        &clean,
        CEILING,
        E::TableRowsCeiling {
            table: 0x02,
            rows: 0x0100_0000
        },
        |b| put32(b, count_of(t::TYPE_DEF), 0x0100_0000)
    );
    refused!(&clean, CEILING, E::TotalRowsCeiling { .. }, |b| put32(
        b,
        count_of(t::CUSTOM_ATTRIBUTE),
        0x00FF_FFFF
    ));
    refused!(&clean, MALFORMED, E::TablesPastStream { .. }, |b| put32(
        b,
        count_of(t::CUSTOM_ATTRIBUTE),
        100_000
    ));

    // The rows. TypeDef: Flags 0, Name 4, Namespace 6, Extends 8,
    // FieldList 10, MethodList 12 (every index two bytes in `Small`).
    let circle = image
        .types
        .iter()
        .find(|ty| ty.full_name == "Rdex.Fixture.Circle")
        .unwrap()
        .token
        .rid();
    refused!(&clean, MALFORMED, E::StringOffsetOutsideHeap { .. }, |b| {
        put16(b, at.cell(&image, t::TYPE_DEF, circle, 4), 0xFFF0)
    });
    // A heap with no terminator after its first byte is read, not refused,
    // since fix round 1b: every name runs to the heap's end, as SRM reads
    // it (`an_unterminated_last_name_reads_to_the_end_of_the_heap`).
    refused!(&clean, MALFORMED, E::CodedIndexTagInvalid { .. }, |b| {
        // TypeDefOrRef tag 3 names no table.
        put16(b, at.cell(&image, t::TYPE_DEF, circle, 8), (1 << 2) | 3)
    });
    refused!(&clean, MALFORMED, E::ListNotAscending { .. }, |b| {
        put16(b, at.cell(&image, t::TYPE_DEF, circle, 12), 1)
    });
    refused!(&clean, MALFORMED, E::ListOutOfRange { .. }, |b| {
        let last = image.rows(t::TYPE_DEF);
        put16(b, at.cell(&image, t::TYPE_DEF, last, 12), 0x7000)
    });
    refused!(
        &clean,
        MALFORMED,
        E::MembersOwnedByNobody {
            table: 0x06,
            rows: 1
        },
        |b| {
            // `<Module>` and `NoteAttribute` both start at method 1; moving
            // both to 2 leaves method 1 with no owner.
            for rid in [1, 2] {
                put16(b, at.cell(&image, t::TYPE_DEF, rid, 12), 2);
            }
        }
    );
    // Module: Generation 0, Name 2, Mvid 4.
    refused!(
        &clean,
        MALFORMED,
        E::GuidIndexOutsideHeap { index: 99, .. },
        |b| { put16(b, at.cell(&image, t::MODULE, 1, 4), 99) }
    );
    // MethodDef: RVA 0, ImplFlags 4, Flags 6, Name 8, Signature 10.
    refused!(&clean, MALFORMED, E::BlobOffsetOutsideHeap { .. }, |b| {
        put16(b, at.cell(&image, t::METHOD_DEF, 1, 10), 0xFFF0)
    });
    // A length that runs past the heap (task FUZZ: a first byte that is no
    // compressed length at all is the empty blob, as SRM reads it — held by
    // `a_blob_length_that_is_no_compressed_integer_is_the_empty_blob`).
    refused!(&clean, MALFORMED, E::BlobMalformed { .. }, |b| {
        let offset = u16::from_le_bytes(
            b[at.cell(&image, t::METHOD_DEF, 1, 10)..][..2]
                .try_into()
                .unwrap(),
        );
        b[blob + offset as usize] = 0xBF;
        b[blob + offset as usize + 1] = 0xFF;
    });
    // An unreadable IL body is not a refusal of the image since fix round
    // 1: `one_unreadable_il_body_costs_that_method_its_body_not_the_image`.
    // NestedClass: NestedClass 0, EnclosingClass 2.
    refused!(&clean, CEILING, E::NestingTooDeep { .. }, |b| {
        let nested = at.cell(&image, t::NESTED_CLASS, 1, 0);
        let value = u16::from_le_bytes(b[nested..nested + 2].try_into().unwrap());
        put16(b, at.cell(&image, t::NESTED_CLASS, 1, 2), value)
    });
    refused!(&clean, MALFORMED, E::NestedClassOutOfRange { .. }, |b| {
        put16(b, at.cell(&image, t::NESTED_CLASS, 1, 2), 0x7000)
    });
    refused!(&clean, MALFORMED, E::NestedClassDuplicate { .. }, |b| {
        let first = at.cell(&image, t::NESTED_CLASS, 1, 0);
        let value = u16::from_le_bytes(b[first..first + 2].try_into().unwrap());
        put16(b, at.cell(&image, t::NESTED_CLASS, 2, 0), value)
    });
    // GenericParam: Number 0, Flags 2, Owner 4 (TypeOrMethodDef, 1 bit).
    refused!(
        &clean,
        MALFORMED,
        E::GenericParamOwnerOutOfRange { .. },
        |b| { put16(b, at.cell(&image, t::GENERIC_PARAM, 1, 4), 0x7000 << 1) }
    );
    // CustomAttribute: Parent 0, Type 2 (CustomAttributeType, 3 bits).
    refused!(
        &clean,
        MALFORMED,
        E::CodedIndexTagInvalid { tag: 0, .. },
        |b| { put16(b, at.cell(&image, t::CUSTOM_ATTRIBUTE, 1, 2), 1 << 3) }
    );
    // `strings_header` is used by the stream-size case above.
    let _ = strings_header;
}

/// Task FUZZ (the `clr_metadata` target's batch oracle): a blob whose bytes
/// are no compressed length — a first byte `111xxxxx` — and a blob offset at
/// the heap's very end are the **empty** blob, as SRM's `BlobHeap.GetBytes`
/// answers them (measured: SRM read such a file whole where rdex refused
/// it); the rest of the image reads as it did.
#[test]
fn a_blob_length_that_is_no_compressed_integer_is_the_empty_blob() {
    let Some(small) = built(Variant::Small) else {
        return;
    };
    let clean = small.bytes();
    let image = read(&clean);
    let at = locate(&clean);
    let (_, blob, blob_size) = at.stream("#Blob");
    // MethodDef: RVA 0, ImplFlags 4, Flags 6, Name 8, Signature 10.
    let cell = at.cell(&image, table::METHOD_DEF, 1, 10);
    let offset = u16::from_le_bytes(clean[cell..cell + 2].try_into().unwrap());
    let mut no_length = clean.clone();
    no_length[blob + offset as usize] = 0xFF;
    let read_no_length = read(&no_length);
    let first = |i: &ManagedImage| i.methods().next().expect("a method").1.signature.clone();
    assert_eq!(first(&read_no_length), Vec::<u8>::new());
    assert_eq!(read_no_length.types.len(), image.types.len());
    let mut at_end = clean.clone();
    put16(
        &mut at_end,
        cell,
        u16::try_from(blob_size).expect("a two-byte index"),
    );
    assert_eq!(first(&read(&at_end)), Vec::<u8>::new());
    // One past the end is outside the heap, as before.
    let mut past = clean.clone();
    put16(
        &mut past,
        cell,
        u16::try_from(blob_size + 1).expect("a two-byte index"),
    );
    assert!(matches!(
        read_managed_image(&past),
        Err(ClrMetadataError::BlobOffsetOutsideHeap { .. })
    ));
}

#[test]
fn a_name_longer_than_the_ceiling_is_refused_by_name() {
    let Some(large) = built(Variant::Large) else {
        return;
    };
    let clean = large.bytes();
    let at = locate(&clean);
    let (_, strings, size) = at.stream("#Strings");
    assert!(size as usize > 2 * rdex::limits::MAX_CLR_NAME_LENGTH);
    let error = refusal(&clean, |b| {
        // No terminator for the first 8 KiB of the heap: every name there
        // runs past the ceiling.
        b[strings + 1..strings + 1 + 2 * rdex::limits::MAX_CLR_NAME_LENGTH].fill(b'A')
    });
    assert!(
        matches!(error, ClrMetadataError::NameTooLong { .. }),
        "{error:?}"
    );
    assert_eq!(error.code(), CEILING);
    assert!(error.to_string().contains("MAX_CLR_NAME_LENGTH"), "{error}");
}

// ---------------------------------------------------------------------------
// A synthetic root: what no compiler writes
// ---------------------------------------------------------------------------

/// A metadata root with a `#~` stream declaring `rows` (every row zero,
/// every index two bytes) and empty heaps.
fn synthetic(rows: &[(u8, u32)], heap_sizes: u8, extra: Option<u32>) -> Vec<u8> {
    Synthetic {
        heap_sizes,
        extra,
        ..Synthetic::zeroed(rows, 4096)
    }
    .root()
}

#[test]
fn what_no_compiler_writes_is_refused_by_name_and_the_extra_data_word_is_read() {
    use ClrMetadataError as E;
    use table as t;
    // One Module row, nothing else: read, with its empty name.
    let image = read_clr_metadata(&synthetic(&[(t::MODULE, 1)], 0, None)).expect("reads");
    assert_eq!(image.module.name, "");
    assert!(image.types.is_empty());
    // The `EXTRA_DATA` bit: four bytes after the row counts, skipped; the
    // same rows read the same.
    let extra = read_clr_metadata(&synthetic(&[(t::MODULE, 1)], 0x40, Some(0xDEAD_BEEF)))
        .expect("reads with extra data");
    assert_eq!(extra.module, image.module);
    assert_eq!(
        extra.tables[0].offset,
        image.tables[0].offset + 4,
        "the rows start four bytes later"
    );
    for (rows, check) in [
        (
            vec![(t::MODULE, 0)],
            (|e: &E| matches!(e, E::ModuleRows { rows: 0 })) as fn(&E) -> bool,
        ),
        (vec![(t::MODULE, 2)], |e| {
            matches!(e, E::ModuleRows { rows: 2 })
        }),
        (vec![(t::MODULE, 1), (t::ASSEMBLY, 2)], |e| {
            matches!(e, E::AssemblyRows { rows: 2 })
        }),
        // In a compressed stream an indirection table or ENCMap is refused
        // as listed, rows or none (task FUZZ; SRM: "Illegal tables in
        // compressed metadata stream"). In an uncompressed one, below, an
        // indirection table is refused only when it has rows. ENCLog reads
        // (the last case).
        (vec![(t::MODULE, 1), (t::METHOD_PTR, 1)], |e| {
            matches!(e, E::TableNotAllowedInCompressedStream { table: 0x05 })
        }),
        (vec![(t::MODULE, 1), (t::EVENT_PTR, 0)], |e| {
            matches!(e, E::TableNotAllowedInCompressedStream { table: 0x13 })
        }),
        (vec![(t::MODULE, 1), (t::ENC_MAP, 0)], |e| {
            matches!(e, E::TableNotAllowedInCompressedStream { table: 0x1F })
        }),
        (vec![(t::MODULE, 1), (t::METHOD_DEF, 2)], |e| {
            matches!(
                e,
                E::MembersOwnedByNobody {
                    table: 0x06,
                    rows: 2
                }
            )
        }),
    ] {
        let error = read_clr_metadata(&synthetic(&rows, 0, None))
            .expect_err("a synthetic root no compiler writes");
        assert!(check(&error), "{rows:?}: {error:?}");
        assert!(matches!(error.code(), "PE0100" | "PE0102"), "{error}");
    }
    // `#-`: an indirection table with rows is refused by this reader, which
    // does not follow them (PE0102); one listed with none reads.
    let uncompressed = |rows: &[(u8, u32)]| Synthetic::zeroed(rows, 4096).root_uncompressed();
    for (rows, table, count) in [
        (vec![(t::MODULE, 1), (t::METHOD_PTR, 1)], 0x05u8, 1u32),
        (vec![(t::MODULE, 1), (t::FIELD_PTR, 3)], 0x03, 3),
    ] {
        let error = read_clr_metadata(&uncompressed(&rows)).expect_err("rows to follow");
        assert!(
            matches!(error, E::IndirectionTable { table: t, rows: r } if t == table && r == count),
            "{rows:?}: {error:?}"
        );
        assert_eq!(error.code(), "PE0102", "{error}");
    }
    let image = read_clr_metadata(&uncompressed(&[(t::MODULE, 1), (t::EVENT_PTR, 0)]))
        .expect("an empty indirection table in #- reads");
    assert!(image.uncompressed_tables);
    // ENCLog in #~: the runtime writes it into a snapshot of an edited
    // module, and SRM reads it; so does this reader.
    read_clr_metadata(&synthetic(&[(t::MODULE, 1), (t::ENC_LOG, 0)], 0, None))
        .expect("ENCLog in #~ reads");
}

// ---------------------------------------------------------------------------
// The function map's managed branch
// ---------------------------------------------------------------------------

#[test]
fn a_managed_image_maps_to_its_methods_and_says_it_is_managed() {
    let Some(small) = built(Variant::SmallX64) else {
        return;
    };
    let bytes = small.bytes();
    let image = read(&bytes);
    let map = FunctionMap::of_file(&bytes).expect("a managed image maps");
    let managed = map.managed().expect("the map says it is managed");
    assert_eq!(managed, &image);
    assert!(map.is_64_bit(), "SmallX64 is PE32+");
    {
        use object::read::pe::{ImageNtHeaders as _, ImageOptionalHeader as _, PeFile64};
        let parsed = PeFile64::parse(&*bytes).expect("PE32+");
        assert_eq!(
            map.base(),
            parsed.nt_headers().optional_header().image_base(),
            "the header's ImageBase"
        );
    }
    assert!(map.data().is_empty());
    // Every method with an RVA is a function at it, named by its type and
    // itself, from the metadata; every function is such a method.
    let with_rva: Vec<_> = image.methods().filter(|(_, m)| m.rva.is_some()).collect();
    assert_eq!(map.functions().len(), with_rva.len());
    for (ty, m) in &with_rva {
        let rva = m.rva.unwrap();
        let function = map
            .function_starting_at(rva)
            .unwrap_or_else(|| panic!("{}::{} at {rva:#x}", ty.full_name, m.name));
        assert_eq!(
            function.name,
            Name::ManagedMethod {
                type_name: ty.full_name.clone(),
                method: m.name.clone()
            }
        );
        assert_eq!(function.source, NameSource::ClrMetadata);
        assert_eq!(function.evidence, [Evidence::MethodDef { token: m.token }]);
        assert_eq!(
            function.code,
            FunctionCode::Il,
            "an IL body is not machine code"
        );
        let body = *m.il().expect("an IL body");
        assert_eq!(function.extent, Some(rva..rva + body.len()));
        // An address inside the IL is this method's.
        let last = rva + body.len() - 1;
        assert_eq!(map.function_at(last).map(|f| f.start), Some(rva));
    }
    let main = map
        .functions()
        .iter()
        .find(|f| f.name_at(map.base()) == "Rdex.Fixture.Program::Main")
        .expect("Main is a function");
    assert_eq!(
        Some(Token(managed.entry_point.unwrap().0)),
        main.evidence.iter().find_map(|e| match e {
            Evidence::MethodDef { token } => Some(*token),
            _ => None,
        })
    );
    // The P/Invoke has no RVA, so no start — and is still named, in
    // `managed()`.
    assert!(
        !map.functions()
            .iter()
            .any(|f| f.name_at(0).ends_with("::GetTickCount"))
    );
    assert!(
        managed
            .methods()
            .any(|(_, m)| m.name == "GetTickCount" && m.rva.is_none())
    );
    // The summary says it is managed.
    let notes = map.diagnostics().by_code("PE0103");
    assert_eq!(notes.len(), 1, "{}", map.diagnostics());
    assert!(notes[0].message.contains("a managed image"), "{}", notes[0]);
    assert!(map.diagnostics().by_code("PE0093").is_empty());
}

#[test]
fn a_native_image_maps_through_of_file_as_through_the_loader() {
    // Any native DLL the host has will do; kernel32 is on every Windows.
    let bytes = match host_files::read(r"C:\Windows\System32\kernel32.dll") {
        Ok(bytes) => bytes,
        Err(failure) if failure.is_absent() => {
            eprintln!("skipping: no kernel32.dll on this host ({failure})");
            return;
        }
        Err(failure) => panic!("this host cannot read {failure}"),
    };
    assert!(FunctionMap::of_managed(&bytes).expect("reads").is_none());
    let map = FunctionMap::of_file(&bytes).expect("maps");
    assert!(map.managed().is_none());
    let image = rdex::pe_image::PeImage::load(&bytes).expect("loads");
    let direct = FunctionMap::of_with_type_recovery(&image);
    assert_eq!(map.functions(), direct.functions());
    assert_eq!(map.data(), direct.data());
    assert!(
        map.functions()
            .iter()
            .all(|f| f.code == FunctionCode::Native),
        "a native image's functions are machine code"
    );
}

#[test]
fn a_refused_managed_image_is_an_error_of_of_file_not_a_native_map() {
    let Some(small) = built(Variant::Small) else {
        return;
    };
    let mut bytes = small.bytes();
    let at = locate(&bytes);
    bytes[at.root] = b'X';
    let error = FunctionMap::of_file(&bytes).expect_err("the metadata is refused");
    let typed = error
        .downcast_ref::<ClrMetadataError>()
        .expect("the typed refusal is inside");
    assert!(matches!(typed, ClrMetadataError::BadSignature { .. }));
}

// ---------------------------------------------------------------------------
// Names that are not UTF-8, and hostile bytes in general
// ---------------------------------------------------------------------------

#[test]
fn a_name_that_is_not_utf8_is_read_lossily_and_counted() {
    let Some(small) = built(Variant::Small) else {
        return;
    };
    let bytes = clr_fixture::odd_names_fixture(&small.bytes());
    let image = read(&bytes);
    let renamed: Vec<&str> = image
        .types
        .iter()
        .filter(|t| t.name.contains('\u{FFFD}'))
        .map(|t| t.name.as_str())
        .collect();
    assert!(
        image.types.iter().any(|t| t.name == "Po\tnt"),
        "a control character is read as itself"
    );
    assert_eq!(renamed, ["C\u{FFFD}\u{FFFD}cle"]);
    let notes = image.diagnostics.by_code("PE0104");
    assert_eq!(notes.len(), 1, "{}", image.diagnostics);
    assert!(
        notes[0].message.starts_with("#Strings names not UTF-8: 1;"),
        "{}",
        notes[0]
    );
    // The function map carries the note on.
    let map = FunctionMap::of_file(&bytes).expect("maps");
    assert_eq!(map.diagnostics().by_code("PE0104").len(), 1);
}

/// A small deterministic generator, so a failure names its seed.
struct SplitMix(u64);

impl SplitMix {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
}

/// Random bytes of the metadata and the method bodies flipped, thousands
/// of times: every read ends in a result or a named refusal — no panic
/// (this binary is built with overflow checks), and the result, when there
/// is one, is bounded by the ceilings.
#[test]
fn random_mutations_of_the_metadata_never_panic() {
    let Some(small) = built(Variant::Small) else {
        return;
    };
    let clean = small.bytes();
    let at = locate(&clean);
    let metadata_size = u32::from_le_bytes(
        clean[at.clr_header + 12..at.clr_header + 16]
            .try_into()
            .unwrap(),
    ) as usize;
    let mut rng = SplitMix(0x7A5C_0012);
    let (mut read_ok, mut refused) = (0u32, 0u32);
    for _ in 0..20_000 {
        let mut bytes = clean.clone();
        let flips = 1 + rng.next() % 8;
        for _ in 0..flips {
            // Mostly inside the metadata; sometimes anywhere in the file
            // (the CLR header, the IL bodies).
            let at_byte = if rng.next().is_multiple_of(4) {
                (rng.next() as usize) % bytes.len()
            } else {
                at.root + (rng.next() as usize) % metadata_size
            };
            bytes[at_byte] = rng.next() as u8;
        }
        match read_managed_image(&bytes) {
            Ok(Some(image)) => {
                read_ok += 1;
                let rows: u64 = image.tables.iter().map(|t| u64::from(t.rows)).sum();
                assert!(rows <= rdex::limits::MAX_CLR_TOTAL_ROWS);
                let _ = FunctionMap::of_managed(&bytes);
            }
            Ok(None) => {}
            Err(error) => {
                refused += 1;
                assert!(error.code().starts_with("PE010"), "{error}");
            }
        }
    }
    eprintln!("20,000 mutations: {read_ok} read, {refused} refused");
    assert!(read_ok > 0 && refused > 0, "both outcomes are reached");
}

/// Found by `random_mutations_of_the_metadata_never_panic` (seed
/// 0x7A5C0012): a section whose `PointerToRawData` lies past the end of the
/// file made `FileView::file_range_of_rva` compute `end - offset` below
/// zero — `bool::then_some` evaluates its argument before the test — a
/// debug-build panic in the reader under `read_clr_header`,
/// `PeInspect::clr_header` and every file reader built on it.
#[test]
fn a_section_whose_raw_data_starts_past_the_file_is_refused_not_a_panic() {
    let Some(small) = built(Variant::Small) else {
        return;
    };
    let mut bytes = small.bytes();
    let text = bytes[..1024]
        .windows(8)
        .position(|w| w == b".text\0\0\0")
        .expect("a .text section header");
    // IMAGE_SECTION_HEADER: PointerToRawData at +20.
    put32(&mut bytes, text + 20, 0x7FFF_0000);
    let header = rdex::read_clr_header(&bytes);
    assert!(header.is_err(), "{header:?}");
    let error = read_managed_image(&bytes).expect_err("refused");
    assert!(matches!(error, ClrMetadataError::Header(_)), "{error:?}");
}

// ---------------------------------------------------------------------------
// Fix round 1 (the review of task 12)
// ---------------------------------------------------------------------------

/// Review I1: a four-byte coded index carries up to 31 row bits and a
/// token 24. Masking the rest turned `TypeDef` row 0x0100_0001 into row 1,
/// a real type the file never named; SRM refuses the row ("Invalid coded
/// index"), and so does rdex now, by name.
#[test]
fn a_coded_index_row_above_24_bits_is_refused_by_name_not_masked() {
    let Some(large) = built(Variant::Large) else {
        return;
    };
    let bytes = clr_fixture::coded_row_above_24_bits(&large.bytes());
    let error = read_managed_image(&bytes).expect_err("the row does not fit a token");
    assert_eq!(
        error,
        ClrMetadataError::CodedIndexRowOutOfRange {
            row: Token::new(table::CUSTOM_ATTRIBUTE, 1),
            coded: "HasCustomAttribute",
            value: 0x0100_0001,
        }
    );
    assert_eq!(error.code(), MALFORMED);
    // The same through `GenericParam.Owner` (a four-byte `TypeOrMethodDef`
    // in `Huge`), where the masked row used to pass the owner range check
    // and attach the parameter to the wrong type.
    let Some(huge) = built(Variant::Huge) else {
        return;
    };
    let clean = huge.bytes();
    let image = read(&clean);
    assert_eq!(
        image.tables[usize::from(table::GENERIC_PARAM)].row_size,
        2 + 2 + 4 + 4,
        "Huge's TypeOrMethodDef and #Strings indexes are four bytes"
    );
    let at = locate(&clean);
    let error = refusal(&clean, |b| {
        put32(
            b,
            at.cell(&image, table::GENERIC_PARAM, 1, 4),
            0x0100_0001 << 1, // tag 0: TypeDef
        )
    });
    assert!(
        matches!(
            error,
            ClrMetadataError::CodedIndexRowOutOfRange {
                coded: "TypeOrMethodDef",
                value: 0x0100_0001,
                ..
            }
        ),
        "{error:?}"
    );
}

/// What a read of a copy with one unreadable IL body must look like: the
/// image read, the method named with its token and RVA and its body the
/// named error, one `PE0105` counting it, every other body read — and the
/// function map built, the method a function at its RVA with no extent.
fn only_this_body_is_unreadable(bytes: &[u8], method: Token, want: IlBodyError) {
    let image = read_managed_image(bytes)
        .unwrap_or_else(|error| panic!("one bad body refused the image: {error}"))
        .expect("managed");
    let mut seen = false;
    for (ty, m) in image.methods() {
        if m.token == method {
            seen = true;
            assert_eq!(m.il_body, Some(Err(want)), "{}::{}", ty.full_name, m.name);
            assert!(m.rva.is_some(), "it keeps its RVA");
            assert!(!m.name.is_empty(), "it keeps its name");
        } else if m.rva.is_some() && !m.is_native() {
            assert!(
                matches!(m.il_body, Some(Ok(_))),
                "{}::{}: {:?}",
                ty.full_name,
                m.name,
                m.il_body
            );
        }
    }
    assert!(seen, "the method {method} is in the image");
    let notes = image.diagnostics.by_code("PE0105");
    assert_eq!(notes.len(), 1, "{}", image.diagnostics);
    assert_eq!(notes[0].severity, rdex::diagnostics::Severity::Degraded);
    assert!(
        notes[0]
            .message
            .starts_with("IL method headers unreadable: 1 (the first: "),
        "{}",
        notes[0]
    );
    assert!(notes[0].message.contains(&want.to_string()), "{}", notes[0]);
    // The function map: built, the method at its RVA with no extent.
    let rva = image
        .methods()
        .find(|(_, m)| m.token == method)
        .and_then(|(_, m)| m.rva)
        .expect("an RVA");
    for map in [
        FunctionMap::of_managed(bytes)
            .expect("of_managed does not fail for one body")
            .expect("managed"),
        FunctionMap::of_file(bytes).expect("of_file does not fail for one body"),
    ] {
        let function = map
            .function_starting_at(rva)
            .expect("the method is a function at its RVA");
        assert_eq!(function.extent, None, "nothing measured it");
        assert_eq!(function.evidence, [Evidence::MethodDef { token: method }]);
        assert_eq!(map.diagnostics().by_code("PE0105").len(), 1);
        assert!(
            map.diagnostics().by_code("PE0103")[0]
                .message
                .contains("1 IL bodies whose header could not be read"),
            "{}",
            map.diagnostics()
        );
    }
}

/// Review I2: one unreadable IL header used to refuse the whole image — a
/// body encrypted in place (ConfuserEx's anti-tamper and its forks), which
/// the runtime and SRM read because a body is validated only when it is
/// compiled. The review's probe: the first body's first byte set to 0x00.
#[test]
fn one_unreadable_il_body_costs_that_method_its_body_not_the_image() {
    let Some(small) = built(Variant::Small) else {
        return;
    };
    let (bytes, method) = clr_fixture::first_body_byte_zeroed(&small.bytes());
    only_this_body_is_unreadable(&bytes, method, IlBodyError::NeitherTinyNorFat { first: 0 });
}

#[test]
fn a_method_rva_outside_every_section_costs_that_method_its_body_only() {
    let Some(small) = built(Variant::Small) else {
        return;
    };
    let (bytes, method) = clr_fixture::method_rva_outside_sections(&small.bytes());
    only_this_body_is_unreadable(&bytes, method, IlBodyError::HeaderNotInFile);
}

#[test]
fn a_body_that_runs_past_its_section_costs_that_method_its_body_only() {
    let Some(small) = built(Variant::Small) else {
        return;
    };
    let (bytes, method) = clr_fixture::body_past_section_end(&small.bytes());
    only_this_body_is_unreadable(
        &bytes,
        method,
        IlBodyError::CodeNotInFile {
            header_size: 12,
            code_size: 0x0010_0000,
        },
    );
}

/// Review M8, aligned with SRM (`MethodBodyBlock.Create`): a
/// `LocalVarSigTok` of the nil `StandAloneSig` is no signature, and a token
/// of another table is a bad body — for that method only.
#[test]
fn a_local_signature_is_read_as_the_reference_reads_it() {
    let Some(small) = built(Variant::Small) else {
        return;
    };
    let clean = small.bytes();
    let fat = |image: &ManagedImage| {
        image
            .methods()
            .find(|(t, m)| (t.full_name.as_str(), m.name.as_str()) == clr_fixture::FAT_BODY)
            .map(|(_, m)| m.clone())
            .expect("the fat body")
    };
    let clean_local = fat(&read(&clean)).il().expect("read").local_var_sig;
    assert_eq!(
        clean_local.map(|t| t.table()),
        Some(table::STAND_ALONE_SIG),
        "csc names a StandAloneSig row"
    );
    let (nil, _) = clr_fixture::local_signature(&clean, 0x1100_0000);
    let body = *fat(&read(&nil))
        .il()
        .expect("a nil signature is no signature");
    assert_eq!(body.local_var_sig, None);
    let (typedef, method) = clr_fixture::local_signature(&clean, 0x0200_0001);
    only_this_body_is_unreadable(
        &typedef,
        method,
        IlBodyError::LocalSignatureNotStandAloneSig { token: 0x0200_0001 },
    );
}

/// Review M8, aligned with SRM: `#Strings` is read trimmed of its
/// alignment padding (`StringHeap.TrimEnd`); an offset at the trimmed end
/// is the empty name, one past it is outside the heap.
#[test]
fn a_name_in_the_strings_padding_is_read_as_the_reference_reads_it() {
    let Some(small) = built(Variant::Small) else {
        return;
    };
    let clean = small.bytes();
    let circle_name = |bytes: &[u8]| {
        let image = read(bytes);
        let circle = image
            .types
            .iter()
            .find(|t| {
                t.namespace == "Rdex.Fixture"
                    && t.methods.iter().any(|m| m.name == "Area")
                    && !t.methods.is_empty()
                    && t.fields.len() == 1
            })
            .expect("Circle, by its shape");
        circle.name.clone()
    };
    assert_eq!(circle_name(&clean), "Circle");
    let (at_end, _) = clr_fixture::name_in_trimmed_padding(&clean, 0);
    assert_eq!(
        circle_name(&at_end),
        "",
        "the trimmed end is the empty name"
    );
    let (in_padding, offset) = clr_fixture::name_in_trimmed_padding(&clean, 1);
    let error = read_managed_image(&in_padding).expect_err("outside the trimmed heap");
    assert!(
        matches!(error, ClrMetadataError::StringOffsetOutsideHeap { offset: o, .. } if o == offset),
        "{error:?}"
    );
}

/// Review M8: a nil coded index with a non-zero tag is read (SRM reads it
/// too, as a nil handle); the token keeps its table and is nil.
#[test]
fn a_nil_coded_index_with_a_tag_is_nil() {
    let Some(small) = built(Variant::Small) else {
        return;
    };
    let image = read(&clr_fixture::nil_coded_indexes_with_tags(&small.bytes()));
    let parent = image.member_refs[0].parent;
    assert!(
        parent.is_nil() && parent.table() == table::TYPE_REF,
        "{parent}"
    );
    let attribute = &image.custom_attributes[0];
    assert!(attribute.parent.is_nil() && attribute.parent.table() == table::TYPE_DEF);
    assert!(attribute.constructor.is_nil() && attribute.constructor.table() == table::MEMBER_REF);
}

/// Review M5: a `#-` stream read successfully — the same tables as `#~`.
#[test]
fn an_uncompressed_table_stream_reads_the_same_tables() {
    let Some(small) = built(Variant::Small) else {
        return;
    };
    let clean = small.bytes();
    let compressed = read(&clean);
    let uncompressed = read(&clr_fixture::uncompressed_table_stream(&clean));
    assert!(!compressed.uncompressed_tables);
    assert!(uncompressed.uncompressed_tables);
    assert_eq!(uncompressed.tables, compressed.tables);
    assert_eq!(uncompressed.types, compressed.types);
    assert_eq!(uncompressed.type_refs, compressed.type_refs);
    assert_eq!(uncompressed.member_refs, compressed.member_refs);
    assert_eq!(uncompressed.custom_attributes, compressed.custom_attributes);
    assert_eq!(uncompressed.assembly_refs, compressed.assembly_refs);
    assert_eq!(uncompressed.entry_point, compressed.entry_point);
}

/// Review M7: the map says which functions are IL. A crafted mixed-mode
/// image (a method whose code type is `Native`; no C++/CLI compiler here
/// builds a real one) has one native function among IL ones.
#[test]
fn a_mixed_mode_map_says_which_functions_are_il() {
    let Some(small) = built(Variant::Small) else {
        return;
    };
    let (bytes, native) = clr_fixture::method_marked_native(&small.bytes());
    let image = read(&bytes);
    let map = FunctionMap::of_file(&bytes).expect("maps");
    let (_, method) = image
        .methods()
        .find(|(_, m)| m.token == native)
        .expect("the method");
    assert!(method.is_native());
    assert_eq!(method.il_body, None, "a native body has no IL header");
    let rva = method.rva.expect("an RVA");
    let function = map.function_starting_at(rva).expect("a function");
    assert_eq!(function.code, FunctionCode::Native);
    assert_eq!(function.extent, None);
    let il = map
        .functions()
        .iter()
        .filter(|f| f.code == FunctionCode::Il)
        .count();
    assert_eq!(il + 1, map.functions().len(), "every other function is IL");
    assert!(il > 10);
}

/// A synthetic root of `types` `TypeDef` rows named `T`, each nested in
/// the one before it for the first `chain` rows: the last of those has
/// `chain` enclosing types.
fn nested_chain(types: u32, chain: u32) -> Vec<u8> {
    use table as t;
    let mut data = Vec::new();
    data.extend_from_slice(&[0; 10]); // Module: every column two bytes, zero.
    for _ in 0..types {
        data.extend_from_slice(&0u32.to_le_bytes()); // Flags
        data.extend_from_slice(&1u16.to_le_bytes()); // Name: "T"
        data.extend_from_slice(&0u16.to_le_bytes()); // Namespace
        data.extend_from_slice(&0u16.to_le_bytes()); // Extends: nil
        data.extend_from_slice(&1u16.to_le_bytes()); // FieldList: empty
        data.extend_from_slice(&1u16.to_le_bytes()); // MethodList: empty
    }
    for nested in 2..=chain + 1 {
        data.extend_from_slice(&(nested as u16).to_le_bytes());
        data.extend_from_slice(&((nested - 1) as u16).to_le_bytes());
    }
    Synthetic {
        rows: vec![
            (t::MODULE, 1),
            (t::TYPE_DEF, types),
            (t::NESTED_CLASS, chain),
        ],
        heap_sizes: 0,
        extra: None,
        table_data: data,
        strings: b"\0T\0\0".to_vec(),
        blob: vec![0, 0, 0, 0],
    }
    .root()
}

/// Review M2: `MAX_CLR_NESTING_DEPTH` counts enclosing types — 64 read (a
/// full name of 65 parts), a 65th refused by name.
#[test]
fn the_nesting_ceiling_reads_64_enclosing_types_and_refuses_65() {
    let depth = rdex::limits::MAX_CLR_NESTING_DEPTH as u32;
    assert_eq!(depth, 64, "the value this test pins");
    let image =
        read_clr_metadata(&nested_chain(depth + 1, depth)).expect("64 enclosing types read");
    let innermost = &image.types[depth as usize];
    assert_eq!(innermost.full_name.split('+').count(), 65);
    assert_eq!(innermost.full_name, vec!["T"; 65].join("+"));
    let error = read_clr_metadata(&nested_chain(depth + 2, depth + 1))
        .expect_err("65 enclosing types are refused");
    assert_eq!(
        error,
        ClrMetadataError::NestingTooDeep {
            nested: Token::new(table::TYPE_DEF, depth + 2)
        }
    );
    assert_eq!(error.code(), CEILING);
}

/// A synthetic root with one `Module` row and `rows` rows of a table the
/// reader sizes and does not walk (`StandAloneSig`, two bytes a row): the
/// cheapest root that declares that many rows.
fn standalone_signatures(rows: u32) -> Vec<u8> {
    Synthetic::zeroed(
        &[(table::MODULE, 1), (table::STAND_ALONE_SIG, rows)],
        10 + 2 * rows as usize,
    )
    .root()
}

/// Review M2: `MAX_CLR_TOTAL_ROWS` pinned — the ceiling reads, one over is
/// refused by name.
#[test]
fn the_total_rows_ceiling_reads_at_it_and_refuses_one_over() {
    let ceiling = rdex::limits::MAX_CLR_TOTAL_ROWS;
    assert_eq!(ceiling, 1_000_000, "the value this test pins");
    let at = (ceiling - 1) as u32;
    let image = read_clr_metadata(&standalone_signatures(at)).expect("the ceiling reads");
    assert_eq!(image.rows(table::STAND_ALONE_SIG), at);
    let error = read_clr_metadata(&standalone_signatures(at + 1)).expect_err("one over");
    assert_eq!(
        error,
        ClrMetadataError::TotalRowsCeiling { rows: ceiling + 1 }
    );
    assert_eq!(error.code(), CEILING);
}

/// `rows` `TypeRef` rows whose names all lie outside a four-byte
/// `#Strings` (and one `Module` row).
fn type_refs_named_outside_the_heap(rows: u32) -> Vec<u8> {
    use table as t;
    // At 2^14 rows or more `ResolutionScope` (two tag bits) is four bytes.
    assert!(rows >= 1 << 14);
    let mut data = vec![0; 10];
    for _ in 0..rows {
        data.extend_from_slice(&0u32.to_le_bytes()); // ResolutionScope: nil
        data.extend_from_slice(&0xFFFFu16.to_le_bytes()); // TypeName
        data.extend_from_slice(&0xFFFFu16.to_le_bytes()); // TypeNamespace
    }
    Synthetic {
        rows: vec![(t::MODULE, 1), (t::TYPE_REF, rows)],
        heap_sizes: 0,
        extra: None,
        table_data: data,
        strings: vec![0, 0, 0, 0],
        blob: vec![0, 0, 0, 0],
    }
    .root()
}

/// Review M6: the total is judged before any row is walked. Under the
/// ceiling these rows are refused for their names; over it, for the count
/// — a reader that walked first would name the string instead.
#[test]
fn the_total_rows_ceiling_is_judged_before_any_row_is_walked() {
    let under = read_clr_metadata(&type_refs_named_outside_the_heap(999_999))
        .expect_err("the names are outside the heap");
    assert!(
        matches!(
            under,
            ClrMetadataError::StringOffsetOutsideHeap { offset: 0xFFFF, .. }
        ),
        "{under:?}"
    );
    let over = read_clr_metadata(&type_refs_named_outside_the_heap(1_000_001))
        .expect_err("over the ceiling");
    assert_eq!(over, ClrMetadataError::TotalRowsCeiling { rows: 1_000_002 });
}

/// The end of a body's exception sections (ECMA-335 II.25.4.5), parsed
/// here from the file: they start at the next four-byte boundary after the
/// code, and each says its size and whether another follows.
fn after_sections(bytes: &[u8], code_end: u32) -> u32 {
    let mut at = code_end.next_multiple_of(4);
    loop {
        let off = file_offset(bytes, at);
        let kind = bytes[off];
        let size = if kind & 0x40 != 0 {
            u32::from_le_bytes([bytes[off + 1], bytes[off + 2], bytes[off + 3], 0])
        } else {
            u32::from(bytes[off + 1])
        };
        assert!(size >= 4, "a section at RVA {at:#x} states {size} bytes");
        at += size;
        if kind & 0x80 == 0 {
            return at;
        }
        at = at.next_multiple_of(4);
    }
}

/// Review M3 / Focus 5: the header sizes and code sizes rdex reads, held
/// to something other than its own header read. csc lays the bodies out
/// back to back, so in RVA order each body — its header, its code and its
/// exception sections — ends where the next begins (a fat header at the
/// next four-byte boundary). A code size read wrong, or a header size, is
/// red on thousands of bodies here, without SRM.
#[test]
fn every_il_body_ends_where_the_next_one_begins() {
    for variant in Variant::ALL {
        let Some(built) = built(variant) else {
            return;
        };
        let bytes = built.bytes();
        let image = read(&bytes);
        let mut bodies: Vec<(u32, rdex::clr_metadata::IlBody)> = image
            .methods()
            .filter_map(|(_, m)| Some((m.rva?, *m.il()?)))
            .collect();
        bodies.sort_by_key(|&(rva, _)| rva);
        let (mut tiny, mut fat, mut sections) = (0u32, 0u32, 0u32);
        for pair in bodies.windows(2) {
            let ((rva, body), (next, _)) = (pair[0], pair[1]);
            let mut end = rva + body.len();
            if body.more_sections {
                sections += 1;
                end = after_sections(&bytes, end);
            }
            let next_first = bytes[file_offset(&bytes, next)];
            let want = if next_first & 3 == 3 {
                fat += 1;
                end.next_multiple_of(4)
            } else {
                tiny += 1;
                end
            };
            assert_eq!(
                next, want,
                "{variant:?}: the body at RVA {rva:#x} ({body:?}) ends at {end:#x}, and the next body starts at {next:#x}"
            );
        }
        assert!(
            bodies.len() >= 20 && tiny > 0 && fat > 0 && sections > 0,
            "{variant:?}: {} bodies, {tiny} tiny and {fat} fat successors, {sections} with sections",
            bodies.len()
        );
    }
}

/// Review M3: two bodies whose headers the source decides, read from the
/// file here and held to rdex's read.
#[test]
fn the_known_bodies_have_the_headers_their_source_gives_them() {
    for variant in Variant::ALL {
        let Some(built) = built(variant) else {
            return;
        };
        let bytes = built.bytes();
        let image = read(&bytes);
        let body_of = |which: (&str, &str)| {
            let (_, rva) = clr_fixture::method_at(&image, which);
            let m = image
                .methods()
                .find(|(t, m)| (t.full_name.as_str(), m.name.as_str()) == which)
                .map(|(_, m)| m)
                .expect("the method");
            (file_offset(&bytes, rva), *m.il().expect("read"))
        };
        // `Empty`: `nop; ret` under a tiny header 0x0A (two bytes, tiny).
        let (at, empty) = body_of(clr_fixture::TINY_BODY);
        assert_eq!(&bytes[at..at + 3], &[0x0A, 0x00, 0x2A], "{variant:?}");
        assert_eq!(
            (empty.header_size, empty.code_size, empty.max_stack),
            (1, 2, 8),
            "{variant:?}"
        );
        assert_eq!(empty.local_var_sig, None);
        assert!(!empty.more_sections && !empty.init_locals);
        // `Guarded`: a fat header of three dwords, a local, a section.
        let (at, guarded) = body_of(clr_fixture::FAT_BODY);
        let flags = u16::from_le_bytes([bytes[at], bytes[at + 1]]);
        assert_eq!(flags & 3, 3, "{variant:?}: fat");
        assert_eq!(flags >> 12, 3, "{variant:?}: three dwords");
        assert_eq!(guarded.header_size, 12, "{variant:?}");
        assert_eq!(
            guarded.max_stack,
            u16::from_le_bytes([bytes[at + 2], bytes[at + 3]])
        );
        assert_eq!(
            guarded.code_size,
            u32::from_le_bytes(bytes[at + 4..at + 8].try_into().unwrap())
        );
        assert!(guarded.more_sections, "{variant:?}: the finally's section");
        assert!(guarded.init_locals, "{variant:?}: csc sets InitLocals");
        assert_eq!(
            guarded.local_var_sig.map(|t| t.table()),
            Some(table::STAND_ALONE_SIG)
        );
    }
}

// ---------------------------------------------------------------------------
// Fix round 1b: three divergences from SRM, measured and aligned
// ---------------------------------------------------------------------------

/// Measured 2026-09-22 through the oracle's helper: when `#Strings` ends in
/// a non-zero byte (so nothing is trimmed), SRM reads the last name to the
/// end of the heap — `GetString` answered `WriteLineAAAA` on this copy.
/// rdex reads it the same way (a name is still bounded by
/// `MAX_CLR_NAME_LENGTH`).
#[test]
fn an_unterminated_last_name_reads_to_the_end_of_the_heap() {
    let Some(small) = built(Variant::Small) else {
        return;
    };
    let (bytes, last_name) = clr_fixture::last_name_unterminated(&small.bytes());
    assert_eq!(
        last_name, "WriteLineAAAA",
        "the copy this test was measured on"
    );
    let image = read(&bytes);
    assert!(
        image.member_refs.iter().any(|r| r.name == last_name),
        "no member reference is named {last_name:?}"
    );
}

/// Measured 2026-09-22: a fat header stating 16 or 8 bytes instead of 12 is
/// refused by SRM (`GetMethodBody` throws) and by the runtime (.NET
/// Framework 4.8 running the copy: `InvalidProgramException` in `Main` for
/// 16, `BadImageFormatException` for 8). rdex refuses that one body too.
#[test]
fn a_fat_header_of_any_size_but_12_costs_that_method_its_body() {
    let Some(small) = built(Variant::Small) else {
        return;
    };
    let clean = small.bytes();
    for (dwords, size) in [(4u16, 16u32), (2, 8)] {
        let (bytes, method) = clr_fixture::fat_header_size(&clean, dwords);
        only_this_body_is_unreadable(
            &bytes,
            method,
            IlBodyError::FatHeaderNotTwelveBytes { size },
        );
    }
}

/// Measured 2026-09-22: a body whose code runs past its section's
/// `VirtualSize` (inside `SizeOfRawData`) is refused by SRM, which bounds a
/// section by the smaller of the two, and by the runtime (the copy runs
/// `Main` and throws `BadImageFormatException` in `Bodies.Empty`) — though
/// the Windows loader maps those bytes from the file (`LoadLibraryExW`
/// `LOAD_LIBRARY_AS_IMAGE_RESOURCE`: `0A-00-2A` at the copy's RVA 0x2C33).
/// rdex refuses that one body too.
#[test]
fn a_body_past_its_sections_virtual_size_costs_that_method_its_body() {
    let Some(small) = built(Variant::Small) else {
        return;
    };
    let (bytes, method, rva) = clr_fixture::body_past_virtual_size(&small.bytes());
    let (va, vsize, _, _) = clr_fixture::text_section(&bytes);
    assert_eq!(rva, va + vsize - 1);
    only_this_body_is_unreadable(
        &bytes,
        method,
        IlBodyError::PastVirtualSize {
            end: rva + 3,
            virtual_end: va + vsize,
        },
    );
}

// ---------------------------------------------------------------------------
// Fix round 2 (the re-review)
// ---------------------------------------------------------------------------

/// Re-review N1: the bytes of a body and the `VirtualSize` that bounds it
/// must come from **one** section. `.text`'s raw data reaches past its
/// `VirtualSize`, so a body there is `.text`'s bytes; with `.reloc` moved
/// to cover the same RVA virtually, a reader that picks the bounding
/// section by another rule bounds it by `.reloc` and reads a body SRM
/// refuses (measured by the re-review: `body 06000015 refused`).
#[test]
fn a_body_past_virtual_size_is_refused_even_when_another_section_covers_it() {
    let Some(small) = built(Variant::Small) else {
        return;
    };
    let (bytes, method, rva) = clr_fixture::overlapping_sections(&small.bytes());
    let (va, vsize, _, raw_size) = clr_fixture::text_section(&bytes);
    assert_eq!(rva, va + vsize, "the first RVA past .text's VirtualSize");
    assert!(raw_size > vsize, "and inside its raw data");
    // The two `FileView` rules answer for the same section: the bytes are
    // there, the bound is `.text`'s, and the body is refused.
    only_this_body_is_unreadable(&bytes, method, IlBodyError::HeaderNotInFile);
}

/// Re-review N2: a section whose `VirtualSize` is 0 occupies its raw data
/// for the Windows loader and for `PeImage::load`, and does not exist for
/// `System.Reflection.Metadata`, which reads `VirtualSize` alone. Measured
/// through the oracle's helper: SRM answers `native` (no metadata) on this
/// copy, rdex reads the image whole. rdex keeps the loader's answer; the
/// pair is pinned here and in the oracle's population
/// (`Expect::Divergence`).
#[test]
fn a_section_with_no_virtual_size_occupies_its_raw_data_as_the_loader_reads_it() {
    let Some(small) = built(Variant::Small) else {
        return;
    };
    let clean = small.bytes();
    let bytes = clr_fixture::text_virtual_size_zero(&clean);
    let (_, vsize, _, raw_size) = clr_fixture::text_section(&bytes);
    assert_eq!(vsize, 0);
    assert!(raw_size > 0);
    let image = read(&bytes);
    let clean_image = read(&clean);
    assert_eq!(image.types, clean_image.types, "every type, every body");
    assert!(
        image.diagnostics.by_code("PE0105").is_empty(),
        "every body is read: {}",
        image.diagnostics
    );
    assert!(FunctionMap::of_file(&bytes).is_ok());
}

/// Re-review N6: the `PE0105` entry counts the unreadable bodies — one
/// entry for the image, whatever the count.
#[test]
fn several_unreadable_bodies_are_one_note_with_their_count() {
    let Some(small) = built(Variant::Small) else {
        return;
    };
    let (bytes, tokens) = clr_fixture::bodies_outside_sections(&small.bytes(), 3);
    let image = read(&bytes);
    let unreadable: Vec<Token> = image
        .methods()
        .filter(|(_, m)| matches!(m.il_body, Some(Err(_))))
        .map(|(_, m)| m.token)
        .collect();
    assert_eq!(unreadable, tokens, "the three methods, and only those");
    let notes = image.diagnostics.by_code("PE0105");
    assert_eq!(
        notes.len(),
        1,
        "one entry for the image: {}",
        image.diagnostics
    );
    assert!(
        notes[0]
            .message
            .starts_with("IL method headers unreadable: 3 (the first: "),
        "{}",
        notes[0]
    );
    // And the map: three functions without an extent, the note carried.
    let map = FunctionMap::of_file(&bytes).expect("maps");
    for token in &tokens {
        let (_, method) = image.method(*token).expect("the method");
        let rva = method.rva.expect("an RVA");
        let function = map.function_starting_at(rva).expect("a function");
        assert_eq!(function.extent, None);
    }
    assert!(
        map.diagnostics().by_code("PE0103")[0]
            .message
            .contains("3 IL bodies whose header could not be read"),
        "{}",
        map.diagnostics()
    );
}

/// Re-review N5: a mixed-mode image is mapped from its metadata alone, and
/// the map's own note says so — its native-only functions are in no map
/// this crate builds (the HANDOFF bullet says the same to the consumer).
#[test]
fn the_managed_map_says_it_is_the_metadatas_rows_and_nothing_else() {
    let Some(small) = built(Variant::Small) else {
        return;
    };
    let (bytes, _) = clr_fixture::method_marked_native(&small.bytes());
    let map = FunctionMap::of_file(&bytes).expect("maps");
    let note = &map.diagnostics().by_code("PE0103")[0];
    assert!(
        note.message
            .contains("a mixed-mode image's native-only functions"),
        "{note}"
    );
    assert!(
        note.message.contains("no MethodDef row) are not here"),
        "{note}"
    );
}

/// Task R7: a managed map is the same facts however often it is built, on
/// whichever thread, and its fingerprint covers the metadata `managed()`
/// answers.
#[test]
fn a_managed_map_is_the_same_facts_every_time_it_is_built() {
    let Some(small) = built(Variant::SmallX64) else {
        return;
    };
    let bytes = small.bytes().to_vec();
    let first = FunctionMap::of_file(&bytes).expect("maps");
    let copy = bytes.clone();
    let threaded = std::thread::spawn(move || FunctionMap::of_file(&copy).expect("maps"))
        .join()
        .expect("no panic");
    assert!(first.managed().is_some());
    assert_eq!(first.fingerprint(), threaded.fingerprint());
    assert_eq!(first, threaded);
}

/// Task R7 fix round 1 (review I1): the fingerprint of a managed map,
/// recorded, as the two native fixtures' are in `function_map_test.rs`. The
/// C# fixture is compiled on the host by the Framework's `csc.exe`, which has
/// no deterministic mode: every compile writes a fresh MVID into `#GUID`. That
/// heap is zeroed here before the map is built (the MVID is then `Some` of 16
/// zero bytes), so the facts are a function of `fixture.cs` and the compiler
/// alone. A change to either moves this number; so does a change to the
/// encoding, which must come with a new `DOMAIN`.
/// Measured stable across a fresh compile (the fixture cache moved aside and
/// rebuilt, 2026-09-24): the same number both times.
///
/// Re-taken 2026-10-27 (task X86-RECALL C1, audit X2) for the fingerprint
/// `DOMAIN` v2 (`function_map/fingerprint.rs`): the x86 discovery work
/// added `Candidate::reason` to the encoded facts and moved the domain, so
/// every map's fingerprint changed, a managed x64 map's like this one
/// included, though its facts did not. The fixture and the host's csc.exe
/// are unchanged.
const SMALL_X64_FINGERPRINT: &str =
    "9931175cce73626ad5b25c38e0eb902b3ce6d9845c9436e2586c7a08ff46b6d6";

#[test]
fn the_fingerprint_of_the_managed_fixture_map_is_recorded() {
    let Some(small) = built(Variant::SmallX64) else {
        return;
    };
    let mut bytes = small.bytes().to_vec();
    let (_, guid, size) = clr_fixture::locate(&bytes).stream("#GUID");
    bytes[guid..guid + size as usize].fill(0);
    let map = FunctionMap::of_file(&bytes).expect("maps");
    let managed = map.managed().expect("managed");
    assert_eq!(managed.module.mvid, Some([0; 16]), "the MVID was zeroed");
    assert!(
        managed.types.iter().any(|t| t.enclosing.is_some()),
        "the fixture has a nested type, so `enclosing` is `Some` somewhere in what is recorded"
    );
    assert_eq!(
        map.fingerprint().to_string(),
        SMALL_X64_FINGERPRINT,
        "the managed fixture's map has another fingerprint than the one recorded: fixture.cs or the host's csc.exe changed (re-take it), or the encoding did (then with a new DOMAIN)"
    );
}

// ---------------------------------------------------------------------------
// Signatures, held to the source (task R9 slice T1)
// ---------------------------------------------------------------------------

use rdex::clr_metadata::sig::{self, MemberRefSig, MethodSig, Primitive, SigType};

/// A type in ILAsm's spelling, its tokens named through `image` — the form
/// the expectations below are written in, read off `signatures.cs`.
fn spell(image: &ManagedImage, ty: &SigType) -> String {
    let name = |token: &Token| -> String {
        if let Some(def) = image.type_def(*token) {
            return def.full_name.clone();
        }
        let r = image
            .type_refs
            .iter()
            .find(|r| r.token == *token)
            .unwrap_or_else(|| panic!("the token {token} names no TypeDef or TypeRef"));
        // A nested type's reference has no namespace of its own.
        if r.namespace.is_empty() {
            r.name.clone()
        } else {
            format!("{}.{}", r.namespace, r.name)
        }
    };
    let join = |types: &[SigType]| {
        types
            .iter()
            .map(|t| spell(image, t))
            .collect::<Vec<_>>()
            .join(", ")
    };
    match ty {
        SigType::Primitive(p) => match p {
            Primitive::Void => "void",
            Primitive::Boolean => "bool",
            Primitive::Char => "char",
            Primitive::I1 => "int8",
            Primitive::U1 => "uint8",
            Primitive::I2 => "int16",
            Primitive::U2 => "uint16",
            Primitive::I4 => "int32",
            Primitive::U4 => "uint32",
            Primitive::I8 => "int64",
            Primitive::U8 => "uint64",
            Primitive::R4 => "float32",
            Primitive::R8 => "float64",
            Primitive::String => "string",
            Primitive::TypedReference => "typedref",
            Primitive::I => "native int",
            Primitive::U => "native uint",
            Primitive::Object => "object",
            other => panic!("{other:?}"),
        }
        .to_string(),
        SigType::Pointer(t) => format!("{}*", spell(image, t)),
        SigType::ByRef(t) => format!("{}&", spell(image, t)),
        SigType::Pinned(t) => format!("{} pinned", spell(image, t)),
        SigType::SzArray(t) => format!("{}[]", spell(image, t)),
        SigType::Array { element, shape } => format!(
            "{}[rank {}; sizes {:?}; bounds {:?}]",
            spell(image, element),
            shape.rank,
            shape.sizes,
            shape.lower_bounds
        ),
        SigType::FnPtr(m) => format!("method {}", spell_method(image, m)),
        SigType::Modified {
            required,
            modifier,
            ty,
        } => format!(
            "{} {}({})",
            spell(image, ty),
            if *required { "modreq" } else { "modopt" },
            name(modifier)
        ),
        SigType::GenericInst { generic, args } => {
            format!("{}<{}>", spell(image, generic), join(args))
        }
        SigType::Var(n) => format!("!{n}"),
        SigType::MVar(n) => format!("!!{n}"),
        SigType::Class(t) => format!("class {}", name(t)),
        SigType::ValueType(t) => format!("valuetype {}", name(t)),
        other => panic!("{other:?}"),
    }
}

/// A method signature: its header, generic count, return type and
/// parameters, a `...` where the sentinel stands.
fn spell_method(image: &ManagedImage, m: &MethodSig) -> String {
    let mut params: Vec<String> = m.params.iter().map(|t| spell(image, t)).collect();
    if (m.required_params as usize) < params.len() {
        params.insert(m.required_params as usize, "...".to_string());
    }
    format!(
        "{:02X} <{}> {} ({})",
        m.header,
        m.generic_params,
        spell(image, &m.ret),
        params.join(", ")
    )
}

/// Each member of `signatures.cs`, decoded, is what its declaration says:
/// the source is the truth here, independently of the host's reader
/// (`clr_metadata_host_oracle.rs` holds every signature of the same
/// assembly to SRM's).
#[test]
fn the_signature_fixture_decodes_to_what_its_source_declares() {
    let built = match clr_fixture::build_signatures() {
        Ok(built) => built,
        Err(skip) => {
            skip.require(REQUIRE_CLR_ORACLE);
            return;
        }
    };
    let image = read(&built.bytes());
    let shapes = image
        .types
        .iter()
        .find(|t| t.full_name == "Rdex.Signatures.Shapes`1")
        .expect("Shapes`1");
    let fields: &[(&str, &str)] = &[
        (
            "Volatile",
            "int32 modreq(System.Runtime.CompilerServices.IsVolatile)",
        ),
        ("Pointer", "int32*"),
        ("PointerToPointer", "uint8**"),
        ("Untyped", "void*"),
        ("Grid", "int32[rank 2; sizes []; bounds [0, 0]]"),
        ("Cube", "float64[rank 3; sizes []; bounds [0, 0, 0]]"),
        ("Jagged", "string[][]"),
        ("JaggedOfGrid", "int32[rank 2; sizes []; bounds [0, 0]][]"),
        ("Own", "!0"),
        ("OwnList", "class System.Collections.Generic.List`1<!0>"),
        (
            "Nested",
            "class System.Collections.Generic.Dictionary`2<string, valuetype Rdex.Signatures.Pair`2<int32, !0>>",
        ),
        (
            "Enumerator",
            "valuetype Enumerator<int32, class System.Collections.Generic.List`1<string>>",
        ),
        ("Enum", "valuetype Rdex.Signatures.Small"),
        ("Z", "bool"),
        ("C", "char"),
        ("I1", "int8"),
        ("U1", "uint8"),
        ("I2", "int16"),
        ("U2", "uint16"),
        ("I4", "int32"),
        ("U4", "uint32"),
        ("I8", "int64"),
        ("U8", "uint64"),
        ("R4", "float32"),
        ("R8", "float64"),
        ("I", "native int"),
        ("U", "native uint"),
        ("O", "object"),
        ("S", "string"),
    ];
    for (field, expected) in fields {
        let f = shapes
            .fields
            .iter()
            .find(|f| f.name == *field)
            .unwrap_or_else(|| panic!("no field {field}"));
        let decoded = sig::decode_field_signature(&f.signature)
            .unwrap_or_else(|error| panic!("{field}: {error}"));
        assert_eq!(decoded.trailing, 0, "{field}");
        assert_eq!(decoded.value.header, 0x06, "{field}");
        assert_eq!(spell(&image, &decoded.value.ty), *expected, "{field}");
    }
    let method = |ty: &str, name: &str| -> String {
        let (_, m) = image
            .methods()
            .find(|(t, m)| t.full_name == ty && m.name == name)
            .unwrap_or_else(|| panic!("no method {ty}::{name}"));
        let decoded = sig::decode_method_signature(&m.signature)
            .unwrap_or_else(|error| panic!("{name}: {error}"));
        assert_eq!(decoded.trailing, 0, "{name}");
        spell_method(&image, &decoded.value)
    };
    let shapes_name = "Rdex.Signatures.Shapes`1";
    for (name, expected) in [
        // HASTHIS | GENERIC, one generic parameter.
        (
            "Convert",
            "30 <1> !!0 (!0&, !!0&, class System.Collections.Generic.List`1<!!0>)",
        ),
        ("Typed", "00 <0> int32 (typedref)"),
        ("Walk", "00 <0> uint8* (uint8*, int32*&, int32)"),
        (
            "Wide",
            "00 <0> int64 (int32, int32, int32, int32, int32, int32, int32, int32, int32, int32, int32, int32, int32, int32, int32, int32, int32, int32)",
        ),
        (
            "Both",
            "10 <1> valuetype System.Collections.Generic.KeyValuePair`2<!0, !!0> (!0, !!0)",
        ),
        ("Instance", "20 <0> int32 (int32[])"),
    ] {
        assert_eq!(method(shapes_name, name), expected, "{name}");
    }
    // VARARG: the definition has no sentinel; the call site has one, and
    // the three extra arguments' types after it.
    assert_eq!(
        method("Rdex.Signatures.Varargs", "Variadic"),
        "05 <0> int32 (int32)"
    );
    let call_site = image
        .member_refs
        .iter()
        .find(|r| r.name == "Variadic")
        .expect("the vararg call site is a MemberRef");
    let decoded =
        sig::decode_member_ref_signature(&call_site.signature).expect("the call site decodes");
    let MemberRefSig::Method(m) = &decoded.value else {
        panic!("a method reference");
    };
    assert_eq!(
        spell_method(&image, m),
        "05 <0> int32 (int32, ..., int32, string, float64)"
    );
    // The generic instantiations the fixture uses are TypeSpec rows.
    let specs = rdex::clr_metadata::read_type_specs(&built.bytes())
        .expect("read")
        .expect("managed");
    let spelled: BTreeSet<String> = specs
        .iter()
        .map(|s| {
            spell(
                &image,
                &sig::decode_type_spec_signature(&s.signature)
                    .expect("a TypeSpec decodes")
                    .value,
            )
        })
        .collect();
    for expected in [
        "class Rdex.Signatures.Shapes`1<string>",
        "valuetype Rdex.Signatures.Pair`2<int32, string>",
        "int32[rank 2; sizes []; bounds [0, 0]]",
    ] {
        assert!(
            spelled.contains(expected),
            "no TypeSpec spells {expected}: {spelled:?}"
        );
    }
}

// ===========================================================================
// The interop tables (task R9 slice T2): refusals and departures on roots
// built here; the host oracle holds the rows to SRM
// ===========================================================================

use rdex::clr_metadata::interop::{
    ClrReadLimits, InteropDeparture, InteropEntry, PInvokeCallConv, read_clr_interop,
};

/// The row an entry answers, or a failure naming what it answered.
fn row<T: std::fmt::Debug>(entry: InteropEntry<'_, T>) -> &T {
    match entry {
        InteropEntry::Row(row) => row,
        other => panic!("expected a row, the lookup answered {other:?}"),
    }
}

/// A root holding only `rows` of `table`, each row's bytes given — and,
/// where `ImplMap` rows are given and `ModuleRef` rows are not, the one
/// `ModuleRef` row (named `T`) every `ImplMap` row here names as its scope:
/// a scope past the table withholds the import (task FUZZ).
fn interop_root(table_rows: &[(u8, Vec<Vec<u8>>)]) -> Vec<u8> {
    let mut table_rows = table_rows.to_vec();
    if table_rows.iter().any(|(t, _)| *t == table::IMPL_MAP)
        && !table_rows.iter().any(|(t, _)| *t == table::MODULE_REF)
    {
        table_rows.push((table::MODULE_REF, vec![vec![0x01, 0x00]]));
    }
    let table_rows = &table_rows[..];
    let mut data = Vec::new();
    let mut sorted: Vec<&(u8, Vec<Vec<u8>>)> = table_rows.iter().collect();
    sorted.sort_by_key(|(t, _)| *t);
    for (_, rows) in &sorted {
        for row in rows {
            data.extend_from_slice(row);
        }
    }
    Synthetic {
        rows: table_rows
            .iter()
            .map(|(t, r)| (*t, r.len() as u32))
            .collect(),
        heap_sizes: 0,
        extra: None,
        table_data: data,
        strings: b"\0T\0\0".to_vec(),
        blob: vec![0, 4, 7, 0, 0, 0],
    }
    .root()
}

/// A `ClassLayout` row: packing, class size, parent `TypeDef` row.
fn class_layout(pack: u16, size: u32, parent: u16) -> Vec<u8> {
    [
        &pack.to_le_bytes()[..],
        &size.to_le_bytes(),
        &parent.to_le_bytes(),
    ]
    .concat()
}

#[test]
fn an_interop_row_is_found_by_its_key_whatever_the_order_and_departures_are_named() {
    // Two ClassLayout rows out of order (the second names TypeDef 1), one
    // of them with a packing ECMA-335 does not allow; a Constant whose
    // padding byte is set; an ImplMap row for MethodDef 1.
    let root = interop_root(&[
        (
            table::CLASS_LAYOUT,
            vec![class_layout(8, 16, 2), class_layout(3, 4, 1)],
        ),
        // Type 0x08 (I4), padding 0x01; parent Field row 1 (HasConstant tag
        // 0); value at #Blob offset 1: four bytes, 7.
        (
            table::CONSTANT,
            vec![vec![0x08, 0x01, 0x04, 0x00, 0x01, 0x00]],
        ),
        // Flags 0x0146 (SupportsLastError, Unicode, Winapi); MethodDef row 1
        // (MemberForwarded tag 1); name "T"; ModuleRef row 1.
        (
            table::IMPL_MAP,
            vec![vec![0x46, 0x01, 0x03, 0x00, 0x01, 0x00, 0x01, 0x00]],
        ),
    ]);
    let tables = read_clr_interop(&root, &ClrReadLimits::new()).expect("reads");
    let layout = row(tables.layout_of(Token::new(table::TYPE_DEF, 1)));
    assert_eq!((layout.packing_size, layout.class_size), (3, 4));
    assert_eq!(
        row(tables.layout_of(Token::new(table::TYPE_DEF, 2))).class_size,
        16
    );
    assert_eq!(
        tables.layout_of(Token::new(table::TYPE_DEF, 3)),
        InteropEntry::Absent
    );
    // In the order the reader meets them: a row's own departure as it is
    // read, a table's order once its rows are.
    assert_eq!(
        tables.departures,
        vec![
            InteropDeparture::PackingSize {
                row: Token::new(table::CLASS_LAYOUT, 2),
                value: 3
            },
            InteropDeparture::NotSorted {
                table: table::CLASS_LAYOUT
            },
            InteropDeparture::ConstantPadding {
                row: Token::new(table::CONSTANT, 1),
                byte: 1
            },
        ]
    );
    let constant = row(tables.constant_of(Token::new(table::FIELD, 1)));
    assert_eq!(
        constant.decode().expect("an I4").value,
        rdex::clr_metadata::attributes::ConstantValue::I4(7)
    );
    let import = row(tables.import_of(Token::new(table::METHOD_DEF, 1)));
    assert!(import.supports_last_error());
    assert_eq!(import.calling_convention(), PInvokeCallConv::Winapi);
    assert_eq!(import.import_name, "T");
    assert_eq!(import.module, Token::new(table::MODULE_REF, 1));
    // The one ModuleRef row `interop_root` adds (a scope past the table is
    // withheld: `an_import_whose_scope_is_past_the_module_refs_is_withheld`).
    assert_eq!(
        tables.module_ref(import.module).map(|m| m.name.as_str()),
        Some("T")
    );
}

/// One invalid entry costs its own lookup and nothing else (fix round 1,
/// review M2): a key two rows name is withheld and named, a size or an
/// offset past `i32::MAX` withholds its row and keeps its bytes, and every
/// other row of the file is read.
#[test]
fn an_interop_key_named_twice_or_a_value_past_i32_is_withheld_and_the_rest_read() {
    let field_layout =
        |offset: u32, field: u16| [&offset.to_le_bytes()[..], &field.to_le_bytes()].concat();
    let root = interop_root(&[
        (
            table::CLASS_LAYOUT,
            vec![
                class_layout(0, 4, 1),
                class_layout(0, 8, 1),
                class_layout(0, 0x8000_0000, 2),
                class_layout(0, 0x7FFF_FFFF, 3),
                class_layout(4, 12, 4),
            ],
        ),
        (
            table::FIELD_LAYOUT,
            vec![field_layout(0x8000_0000, 1), field_layout(8, 2)],
        ),
    ]);
    let tables = read_clr_interop(&root, &ClrReadLimits::new()).expect("the file is read");
    let ty = |rid| Token::new(table::TYPE_DEF, rid);
    let field = |rid| Token::new(table::FIELD, rid);
    // Every lookup answers withheld apart from absent (fix round 2,
    // re-review I1). TypeDef 1: named by two rows, withheld.
    assert_eq!(
        tables.layout_of(ty(1)),
        InteropEntry::Withheld(&InteropDeparture::DuplicateKey {
            table: table::CLASS_LAYOUT,
            key: ty(1),
            rows: 2
        })
    );
    assert_eq!(
        tables.withheld(table::CLASS_LAYOUT, ty(1)),
        Some(&InteropDeparture::DuplicateKey {
            table: table::CLASS_LAYOUT,
            key: ty(1),
            rows: 2
        })
    );
    // A TypeDef no row names is absent, not withheld.
    assert_eq!(tables.layout_of(ty(9)), InteropEntry::Absent);
    // TypeDef 2: its size past i32::MAX, withheld; the row keeps its bytes.
    assert_eq!(
        tables.layout_of(ty(2)),
        InteropEntry::Withheld(&InteropDeparture::ValueOutOfRange {
            row: Token::new(table::CLASS_LAYOUT, 3),
            column: "ClassSize",
            value: 0x8000_0000
        })
    );
    assert_eq!(tables.class_layouts[2].class_size, 0x8000_0000);
    // TypeDef 3 (exactly i32::MAX) and 4 are read.
    assert_eq!(row(tables.layout_of(ty(3))).class_size, 0x7FFF_FFFF);
    assert_eq!(row(tables.layout_of(ty(4))).packing_size, 4);
    assert!(tables.withheld(table::CLASS_LAYOUT, ty(3)).is_none());
    // Field 1: its offset past i32::MAX, withheld; field 2 is read.
    assert!(matches!(
        tables.offset_of(field(1)),
        InteropEntry::Withheld(InteropDeparture::ValueOutOfRange {
            column: "Offset",
            ..
        })
    ));
    assert_eq!(row(tables.offset_of(field(2))).offset, 8);
    assert_eq!(tables.offset_of(field(7)), InteropEntry::Absent);
    // The same key in another table is not withheld by this one.
    assert!(tables.withheld(table::CONSTANT, field(1)).is_none());
    // Named: one PE0133 entry per table with withheld keys.
    let text = tables.diagnostics.to_string();
    assert_eq!(tables.diagnostics.len(), 2, "{text}");
    assert!(
        tables.diagnostics.iter().all(|d| d.code == "PE0133"),
        "{text}"
    );
    assert!(
        text.contains("ClassLayout (0x0F) entries withheld from their lookup: 2"),
        "{text}"
    );
    assert!(
        text.contains("FieldLayout (0x10) entries withheld from their lookup: 1"),
        "{text}"
    );
    // Nothing withheld, nothing named.
    let root = interop_root(&[(table::CLASS_LAYOUT, vec![class_layout(0, 4, 1)])]);
    let tables = read_clr_interop(&root, &ClrReadLimits::new()).expect("reads");
    assert!(tables.diagnostics.is_empty());
}

/// The caller's rows budget: the rows it names are read, one row more is
/// refused naming the budget, and the default is the image readers'.
#[test]
fn the_interop_readers_rows_budget_is_the_callers_and_exact() {
    let root = interop_root(&[(
        table::CLASS_LAYOUT,
        vec![class_layout(0, 4, 1), class_layout(0, 8, 2)],
    )]);
    assert!(read_clr_interop(&root, &ClrReadLimits::new().with_total_rows(2)).is_ok());
    let error = read_clr_interop(&root, &ClrReadLimits::new().with_total_rows(1))
        .expect_err("past the budget");
    assert_eq!(error, ClrMetadataError::RowsBudget { rows: 2, budget: 1 });
    assert_eq!(error.code(), "PE0101");
}

/// Every keyed lookup answers a withheld key apart from an absent one
/// (fix round 2, re-review I1): `import_of`, `layout_of`, `offset_of` and
/// `constant_of` each answer `Row`, `Absent` or `Withheld` with the
/// departure. And a key withheld for two reasons (named twice, one row out
/// of range) is one withheld key in `PE0133`'s count, its first reason
/// answered (re-review n1).
#[test]
fn every_interop_lookup_answers_withheld_apart_from_absent() {
    let field_layout =
        |offset: u32, field: u16| [&offset.to_le_bytes()[..], &field.to_le_bytes()].concat();
    // Constant: I4, parent Field 1 (HasConstant tag 0), value at #Blob 1.
    let constant = vec![0x08, 0x00, 0x04, 0x00, 0x01, 0x00];
    // ImplMap: Winapi, MethodDef 1 (MemberForwarded tag 1), name "T",
    // ModuleRef 1.
    let import = vec![0x00, 0x01, 0x03, 0x00, 0x01, 0x00, 0x01, 0x00];
    let root = interop_root(&[
        (
            table::CLASS_LAYOUT,
            vec![class_layout(0, 0x8000_0000, 5), class_layout(0, 4, 5)],
        ),
        (
            table::FIELD_LAYOUT,
            vec![field_layout(4, 3), field_layout(8, 3)],
        ),
        (table::CONSTANT, vec![constant.clone(), constant]),
        (table::IMPL_MAP, vec![import.clone(), import]),
    ]);
    let tables = read_clr_interop(&root, &ClrReadLimits::new()).expect("the file is read");
    let ty = |rid| Token::new(table::TYPE_DEF, rid);
    let field = |rid| Token::new(table::FIELD, rid);
    let method = |rid| Token::new(table::METHOD_DEF, rid);
    let doubled = |table, key| InteropDeparture::DuplicateKey {
        table,
        key,
        rows: 2,
    };
    // ClassLayout: withheld for both reasons; the first found answers.
    assert_eq!(
        tables.layout_of(ty(5)),
        InteropEntry::Withheld(&InteropDeparture::ValueOutOfRange {
            row: Token::new(table::CLASS_LAYOUT, 1),
            column: "ClassSize",
            value: 0x8000_0000
        })
    );
    assert_eq!(tables.layout_of(ty(6)), InteropEntry::Absent);
    let d = doubled(table::FIELD_LAYOUT, field(3));
    assert_eq!(tables.offset_of(field(3)), InteropEntry::Withheld(&d));
    assert_eq!(tables.offset_of(field(4)), InteropEntry::Absent);
    let d = doubled(table::CONSTANT, field(1));
    assert_eq!(tables.constant_of(field(1)), InteropEntry::Withheld(&d));
    assert_eq!(tables.constant_of(field(2)), InteropEntry::Absent);
    let d = doubled(table::IMPL_MAP, method(1));
    assert_eq!(tables.import_of(method(1)), InteropEntry::Withheld(&d));
    assert_eq!(tables.import_of(method(2)), InteropEntry::Absent);
    // PE0133 counts keys: one per table here, TypeDef 5's two records
    // included.
    let text = tables.diagnostics.to_string();
    assert_eq!(tables.diagnostics.len(), 4, "{text}");
    for name in ["ClassLayout", "FieldLayout", "Constant", "ImplMap"] {
        assert!(
            text.contains(&format!("{name} (0x"))
                && text.contains("withheld from their lookup: 1 "),
            "{name}: {text}"
        );
    }
    assert!(!text.contains("withheld from their lookup: 2"), "{text}");
}

/// Task FUZZ (the `clr_metadata` target's batch oracle): an `ImplMap` row
/// whose `ImportScope` is past the `ModuleRef` table names no DLL. Its
/// entry is withheld (`ImportScopeOutOfRange`, `PE0133`), where SRM's
/// `GetModuleReference` of the scope throws; a nil scope (0) is an import
/// with no module, answered, as SRM answers it.
#[test]
fn an_import_whose_scope_is_past_the_module_refs_is_withheld() {
    // ImplMap: Winapi, MethodDef 1 then 2 (MemberForwarded tag 1), name "T",
    // ModuleRef 2 (one past the one row) then 0 (nil).
    let root = interop_root(&[
        (
            table::IMPL_MAP,
            vec![
                vec![0x00, 0x01, 0x03, 0x00, 0x01, 0x00, 0x02, 0x00],
                vec![0x00, 0x01, 0x05, 0x00, 0x01, 0x00, 0x00, 0x00],
            ],
        ),
        (table::MODULE_REF, vec![vec![0x01, 0x00]]),
    ]);
    let tables = read_clr_interop(&root, &ClrReadLimits::new()).expect("the file is read");
    let method = |rid| Token::new(table::METHOD_DEF, rid);
    assert_eq!(
        tables.import_of(method(1)),
        InteropEntry::Withheld(&InteropDeparture::ImportScopeOutOfRange {
            row: Token::new(table::IMPL_MAP, 1),
            module: 2,
            module_refs: 1,
        })
    );
    let nil = row(tables.import_of(method(2)));
    assert!(nil.module.is_nil());
    assert_eq!(tables.module_ref(nil.module), None);
    assert_eq!(tables.impl_maps.len(), 2, "every row stays in its table");
    let text = tables.diagnostics.to_string();
    assert!(
        text.contains("ImplMap (0x1C) entries withheld from their lookup: 1 ")
            && text.contains("ImportScope is 2, past the 1 ModuleRef row(s)"),
        "{text}"
    );
}

/// Task FUZZ (the `clr_metadata` target's batch oracle): a heap reference
/// one interop row holds past its heap costs that row, not the read — the
/// module's standing rule, which a whole-read refusal broke. A `Constant`
/// whose value the `#Blob` heap does not hold is read, its parent's lookup
/// answers it, and its decode refuses (SRM's `GetDefaultValue` answers the
/// row, its `ReadConstant` throws); an `ImplMap` whose name the `#Strings`
/// heap does not hold is withheld (SRM's `GetString` of it throws).
#[test]
fn a_heap_reference_past_its_heap_costs_its_interop_row_not_the_read() {
    // Constant: I4, parent Field 1 (HasConstant tag 0), value at #Blob 0x20
    // (the heap is six bytes); a second, sound, for Field 2.
    // ImplMap: Winapi, MethodDef 1, name at #Strings 0x40 (four bytes);
    // MethodDef 2, name "T".
    let root = interop_root(&[
        (
            table::CONSTANT,
            vec![
                vec![0x08, 0x00, 0x04, 0x00, 0x20, 0x00],
                vec![0x08, 0x00, 0x08, 0x00, 0x01, 0x00],
            ],
        ),
        (
            table::IMPL_MAP,
            vec![
                vec![0x00, 0x01, 0x03, 0x00, 0x40, 0x00, 0x01, 0x00],
                vec![0x00, 0x01, 0x05, 0x00, 0x01, 0x00, 0x01, 0x00],
            ],
        ),
    ]);
    let tables = read_clr_interop(&root, &ClrReadLimits::new()).expect("the read is not refused");
    let field = |rid| Token::new(table::FIELD, rid);
    let method = |rid| Token::new(table::METHOD_DEF, rid);
    let unreadable = row(tables.constant_of(field(1)));
    assert_eq!(unreadable.value_not_in_heap, Some(0x20));
    assert!(unreadable.value.is_empty());
    assert!(matches!(
        unreadable.decode(),
        Err(rdex::clr_metadata::attributes::AttrError::ValueNotInHeap { offset: 0x20 })
    ));
    assert_eq!(
        row(tables.constant_of(field(2)))
            .decode()
            .expect("an I4")
            .value,
        rdex::clr_metadata::attributes::ConstantValue::I4(7)
    );
    assert!(
        tables
            .departures
            .contains(&InteropDeparture::ConstantValueNotInHeap {
                row: Token::new(table::CONSTANT, 1),
                offset: 0x20
            })
    );
    assert_eq!(
        tables.import_of(method(1)),
        InteropEntry::Withheld(&InteropDeparture::ImportNameNotInHeap {
            row: Token::new(table::IMPL_MAP, 1),
            offset: 0x40
        })
    );
    assert_eq!(row(tables.import_of(method(2))).import_name, "T");
    assert_eq!(tables.impl_maps.len(), 2, "every row stays in its table");
}

/// Task FUZZ fix round 1 (review M2): a `ModuleRef` whose `Name` the
/// `#Strings` heap does not hold costs the imports that name it, not the
/// read. The row is kept with its name empty and marked
/// (`ModuleRefNameNotInHeap`); each `ImplMap` whose scope it is withholds
/// its entry (`ImportModuleNameNotInHeap`), as an import that names no DLL
/// does. SRM reads the name lazily: `GetModuleReference` answers the row
/// and `GetString` of its name throws, so every import naming it is
/// unreadable there too. A second `ModuleRef`, sound, keeps its import.
#[test]
fn a_module_name_past_the_strings_heap_costs_its_imports_not_the_read() {
    // ModuleRef 1: name at #Strings 0x40 (the heap is four bytes); ModuleRef
    // 2: "T". ImplMap: MethodDef 1 from ModuleRef 1, MethodDef 2 from 2.
    let root = interop_root(&[
        (
            table::IMPL_MAP,
            vec![
                vec![0x00, 0x01, 0x03, 0x00, 0x01, 0x00, 0x01, 0x00],
                vec![0x00, 0x01, 0x05, 0x00, 0x01, 0x00, 0x02, 0x00],
            ],
        ),
        (table::MODULE_REF, vec![vec![0x40, 0x00], vec![0x01, 0x00]]),
    ]);
    let tables = read_clr_interop(&root, &ClrReadLimits::new()).expect("the read is not refused");
    let module = |rid| Token::new(table::MODULE_REF, rid);
    let method = |rid| Token::new(table::METHOD_DEF, rid);
    let unreadable = tables.module_ref(module(1)).expect("the row is kept");
    assert_eq!(unreadable.name, "");
    assert_eq!(unreadable.name_not_in_heap, Some(0x40));
    assert!(
        tables
            .departures
            .contains(&InteropDeparture::ModuleRefNameNotInHeap {
                row: module(1),
                offset: 0x40
            })
    );
    assert_eq!(
        tables.import_of(method(1)),
        InteropEntry::Withheld(&InteropDeparture::ImportModuleNameNotInHeap {
            row: Token::new(table::IMPL_MAP, 1),
            module: module(1),
        })
    );
    let sound = row(tables.import_of(method(2)));
    assert_eq!(sound.module, module(2));
    assert_eq!(tables.module_ref(module(2)).expect("row 2").name, "T");
    assert_eq!(tables.impl_maps.len(), 2, "every row stays in its table");
}
