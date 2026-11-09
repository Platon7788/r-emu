//! Pointer tables against the blind fixtures (wave 6, Task 6b — VectRE item
//! 13; review-protocol seat 2): the thirteen switch images and fifteen
//! switches of `jump_table_fixture`, and the nine RTTI images of
//! `rtti_fixture`, **passed without editing either**.
//!
//! Every decoded jump table is held to three things: the fixture's
//! statement of the table (address, kind, targets), the fixture's decoded
//! [`IndexRule`](jump_table_fixture::IndexRule) field for field, and — the
//! oracle for "this table means these targets" — the engine executing the
//! switch for every index in range and two outside it, which must reach
//! exactly the target **rdex's own table** names (not the fixture's list:
//! the fixture's list is compared separately, so an error shared by the
//! fixture and the reader cannot pass both).
//!
//! The controller's rulings on the adjudicated switches, as read:
//! `x64_two_tables_one_function` — two tables (reading B: the boundary is
//! in the code); `x64_split_function_hot_cold` — one table whose function
//! is the hot range plus the chained cold one (reading B); and
//! `x64_llvm_table_relative` — `JumpTableKind::RelativeToTable` (ruling 5).

mod jump_table_fixture;
mod pe_fixture;
mod rtti_fixture;

use std::collections::BTreeSet;

use jump_table_fixture::{ExpectedKind, Switch, SwitchImage, Verdict};
use rdex::pe_image::PeImage;
use rdex::pointer_tables::{
    self, BoundSource, ExtentEvidence, FunctionExtent, JumpEntryKind, JumpSite, JumpTableKind,
    PtrTable, SlotsBound, TableEnd, TableShape,
};
use rdex::{PeRuntimeFunction, read_pe_exception_directory, rtti};

/// The `RUNTIME_FUNCTION` a switch's function is (x64), or the caller's
/// range for it (x86, where there is no `.pdata`).
fn function_of(image: &PeImage, fixture: &SwitchImage, switch: &Switch) -> PeRuntimeFunction {
    if fixture.bits == 64 {
        read_pe_exception_directory(image)
            .unwrap()
            .into_iter()
            .find(|f| f.begin == switch.function.0)
            .unwrap_or_else(|| {
                panic!(
                    "{}/{}: no RUNTIME_FUNCTION begins at {:#x}",
                    fixture.name, switch.name, switch.function.0
                )
            })
    } else {
        let bytes = [
            switch.function.0.to_le_bytes(),
            switch.function.1.to_le_bytes(),
            0u32.to_le_bytes(),
        ]
        .concat();
        PeRuntimeFunction::from_bytes(&bytes.try_into().unwrap())
    }
}

fn expected_kind(fixture: &SwitchImage, kind: &ExpectedKind) -> JumpTableKind {
    match kind {
        ExpectedKind::RvaFromImageBase => JumpTableKind::RvaFromImageBase,
        ExpectedKind::Absolute32 => JumpTableKind::Absolute32,
        ExpectedKind::Absolute64 => JumpTableKind::Absolute64,
        ExpectedKind::RelativeToTable => JumpTableKind::RelativeToTable,
        // The fixture's open question — which encoding a byte-indexed table's
        // entries use — answered as the width's: RVAs on x64 MSVC, absolute
        // VAs on x86 (the two fixtures' own code says so).
        ExpectedKind::ByteIndexed {
            index_table_va,
            index_len,
        } => JumpTableKind::ByteIndexed {
            index_table_va: *index_table_va,
            index_len: *index_len,
            entries: if fixture.bits == 64 {
                JumpEntryKind::RvaFromImageBase
            } else {
                JumpEntryKind::Absolute32
            },
        },
    }
}

/// The site of `table` whose dispatch is at `dispatch`.
fn site_of(table: &PtrTable, dispatch: u64) -> Option<&JumpSite> {
    match &table.shape {
        TableShape::JumpTable { sites, .. } => {
            sites.iter().find(|s| s.index.dispatch_site == dispatch)
        }
        _ => None,
    }
}

/// The table rdex decoded for `switch`'s dispatch site.
fn decoded_for<'a>(tables: &'a [PtrTable], switch: &Switch) -> Option<&'a PtrTable> {
    tables
        .iter()
        .find(|table| site_of(table, switch.index.dispatch_site).is_some())
}

/// rdex's own answer for `index` through the site at `dispatch`: the target
/// its table names, or `None` when the index is outside the bound (the
/// guard's default arm).
fn rdex_target(image: &PeImage, table: &PtrTable, dispatch: u64, index: i64) -> Option<u64> {
    let TableShape::JumpTable { kind, .. } = &table.shape else {
        unreachable!()
    };
    let rule = &site_of(table, dispatch)?.index;
    let position = index.checked_sub(rule.bias)?;
    // The guard compares unsigned: a negative position is above the bound.
    let position = u64::try_from(position).ok()?;
    if position > u64::from(rule.bound) {
        return None;
    }
    let entry = match kind {
        JumpTableKind::ByteIndexed { index_table_va, .. } => {
            let rva = (index_table_va - image.base()) as usize;
            image
                .image()
                .read_array::<1>(rva + position as usize)
                .expect("inside the image")[0] as usize
        }
        _ => position as usize,
    };
    Some(table.slots[entry])
}

fn check_decoded(fixture: &SwitchImage, image: &PeImage, switch: &Switch, table: &PtrTable) {
    let label = format!("{}/{}", fixture.name, switch.name);
    let TableShape::JumpTable { kind, sites, holes } = &table.shape else {
        panic!("{label}: {:?}", table.shape)
    };
    assert_eq!(sites.len(), 1, "{label}: one dispatch reads the table");
    let JumpSite {
        index,
        through_stub,
        base_inferred,
        function,
        ..
    } = &sites[0];
    assert!(holes.is_empty(), "{label}: every fixture entry is a target");
    assert!(
        !base_inferred,
        "{label}: every fixture sets its base in the dispatch's own block"
    );
    assert_eq!(table.va, switch.table.va, "{label}: table address");
    assert_eq!(
        *kind,
        expected_kind(fixture, &switch.table.kind),
        "{label}: kind"
    );
    assert_eq!(table.slots, switch.table.targets, "{label}: targets");
    assert_eq!(
        table.ended_by,
        TableEnd::Bound {
            entries: switch.table.targets.len() as u32
        },
        "{label}"
    );
    let rule = &switch.index;
    assert_eq!(
        index.index_register, rule.index_register,
        "{label}: register"
    );
    assert_eq!(index.index_width, rule.index_width, "{label}: width");
    assert_eq!(index.signed, rule.signed, "{label}: signed");
    assert_eq!(index.bias, rule.bias, "{label}: bias");
    assert_eq!(index.bound, rule.bound, "{label}: bound");
    assert!(
        index.bound_source.is_exact(),
        "{label}: every fixture bounds its index with a compare, not a mask: {:?}",
        index.bound_source
    );
    assert_eq!(index.dispatch_site, rule.dispatch_site, "{label}: site");
    assert_eq!(index.entry_width, rule.entry_width, "{label}: entry width");
    assert_eq!(
        index.index_entry_width, rule.index_entry_width,
        "{label}: index entry width"
    );
    let stub = (switch.dispatch_jmp != rule.dispatch_site).then_some(switch.dispatch_jmp);
    assert_eq!(*through_stub, stub, "{label}: through the stub");
    let begin = fixture.base + u64::from(switch.function.0);
    let end = fixture.base + u64::from(switch.function.1);
    if fixture.bits == 64 {
        let FunctionExtent::Pdata { ranges } = function else {
            panic!("{label}: x64: the function's .pdata ranges, not {function:?}")
        };
        assert_eq!(ranges[0], (begin, end), "{label}: the primary range");
    } else {
        // x86 has no .pdata: the caller's range, clipped where the code
        // says the function ends — at the table itself when the table
        // follows the code in the same section.
        let FunctionExtent::Derived {
            range,
            begin: from,
            end: to,
        } = function
        else {
            panic!("{label}: x86: a derived extent, not {function:?}")
        };
        assert_eq!(range.0, begin, "{label}: the caller's begin");
        assert_eq!(*from, ExtentEvidence::Caller, "{label}");
        assert!(
            range.1 <= end,
            "{label}: {range:x?} inside the caller's range"
        );
        if table.va > begin && table.va < end {
            assert_eq!(
                (range.1, *to),
                (table.va, ExtentEvidence::Table),
                "{label}: the table after the code ends the function"
            );
        } else {
            assert_eq!((range.1, *to), (end, ExtentEvidence::Caller), "{label}");
        }
        assert!(
            function.contains(index.dispatch_site),
            "{label}: the dispatch lies in its own extent"
        );
    }
    // The engine: every index in range and two just outside, against the
    // table rdex decoded.
    let (low, high) = switch.index_range;
    for i in low - 2..=high + 2 {
        let reached = fixture
            .run(switch, i)
            .unwrap_or_else(|error| panic!("{label}: {error}"));
        let ours = rdex_target(image, table, rule.dispatch_site, i);
        assert_eq!(
            reached, ours,
            "{label}: index {i}: the engine reached {reached:x?}, rdex's table names {ours:x?}"
        );
        assert_eq!(ours, switch.decoded_target(i), "{label}: index {i}");
    }
}

/// Every blind switch, by its verdict.
#[test]
fn every_blind_switch_is_decoded_from_its_code_and_executed_by_the_engine() {
    let mut decoded = 0;
    let mut refused = 0;
    for fixture in jump_table_fixture::all_images() {
        let image = PeImage::load(&fixture.file).unwrap();
        for switch in &fixture.switches {
            let label = format!("{}/{}", fixture.name, switch.name);
            let function = function_of(&image, &fixture, switch);
            let (tables, diagnostics) =
                pointer_tables::jump_tables_in_with_diagnostics(&image, &function)
                    .unwrap_or_else(|e| panic!("{label}: {e}"));
            eprintln!("{label}: {} table(s)\n{diagnostics}", tables.len());
            match &switch.verdict {
                Verdict::JumpTable => {
                    let table = decoded_for(&tables, switch)
                        .unwrap_or_else(|| panic!("{label}: no table decoded; {tables:#x?}"));
                    check_decoded(&fixture, &image, switch, table);
                    decoded += 1;
                }
                Verdict::NotJumpTable(why) => {
                    assert!(
                        decoded_for(&tables, switch).is_none(),
                        "{label}: reported as a JumpTable, but {why}"
                    );
                    let site = format!("{:#x}", switch.index.dispatch_site);
                    assert!(
                        diagnostics
                            .by_code("PE0060")
                            .iter()
                            .any(|d| d.message.contains(&site)),
                        "{label}: the refusal is not named under PE0060:\n{diagnostics}"
                    );
                    // The bytes still mean what they say.
                    for i in switch.index_range.0..=switch.index_range.1 {
                        assert_eq!(
                            fixture.run(switch, i).unwrap(),
                            switch.decoded_target(i),
                            "{label}: index {i}"
                        );
                    }
                    refused += 1;
                }
                Verdict::Adjudicate { subject, .. } => {
                    // Reading B for all three, as the controller ruled.
                    let table = decoded_for(&tables, switch).unwrap_or_else(|| {
                        panic!("{label}: reading B decodes a table ({subject})")
                    });
                    check_decoded(&fixture, &image, switch, table);
                    if fixture.name == "x64_split_function_hot_cold" {
                        let site = site_of(table, switch.index.dispatch_site).unwrap();
                        let FunctionExtent::Pdata { ranges } = &site.function else {
                            panic!("{label}: {:?}", site.function)
                        };
                        let cold = fixture.functions[1];
                        assert_eq!(
                            ranges.as_slice(),
                            [
                                (
                                    fixture.base + u64::from(switch.function.0),
                                    fixture.base + u64::from(switch.function.1)
                                ),
                                (
                                    fixture.base + u64::from(cold.0),
                                    fixture.base + u64::from(cold.1)
                                )
                            ],
                            "{label}: the primary, then the chained cold fragment"
                        );
                        // Asked with the fragment, the same table.
                        let fragment = read_pe_exception_directory(&image)
                            .unwrap()
                            .into_iter()
                            .find(|f| f.begin == cold.0)
                            .unwrap();
                        let again = pointer_tables::jump_tables_in(&image, &fragment).unwrap();
                        assert_eq!(again, tables, "{label}: asked through the cold fragment");
                    }
                    decoded += 1;
                }
            }
        }
    }
    eprintln!("{decoded} switch(es) decoded and executed, {refused} refused by the invariant");
    assert_eq!((decoded, refused), (14, 1));
}

/// The data scan never says `JumpTable` (ruling 2): with the function that
/// dispatches through the table not decoded, a table of absolute pointers
/// is a run of code pointers and nothing more.
#[test]
fn a_table_no_decoded_function_claims_is_unknown_never_a_jump_table() {
    let mut seen = 0;
    for fixture in jump_table_fixture::all_images() {
        let image = PeImage::load(&fixture.file).unwrap();
        // x86: no ranges at all; x64: a range that is not the switch's.
        let nothing: Vec<PeRuntimeFunction> = if fixture.bits == 64 {
            vec![PeRuntimeFunction::from_bytes(
                &[
                    0x0FF0u32.to_le_bytes(),
                    0x0FF1u32.to_le_bytes(),
                    0u32.to_le_bytes(),
                ]
                .concat()
                .try_into()
                .unwrap(),
            )]
        } else {
            Vec::new()
        };
        let tables = pointer_tables::pointer_tables(&image, None, &nothing).unwrap();
        for table in &tables {
            assert!(
                !matches!(table.shape, TableShape::JumpTable { .. }),
                "{}: the data scan said JumpTable at {:#x}",
                fixture.name,
                table.va
            );
        }
        for switch in &fixture.switches {
            if switch.table.entry_size != fixture.bits as usize / 8 {
                continue; // RVA and relative tables are not pointer-sized.
            }
            if let Some(table) = tables.iter().find(|t| t.va == switch.table.va) {
                assert!(
                    matches!(table.shape, TableShape::Unknown { .. }),
                    "{}/{}: {:?}",
                    fixture.name,
                    switch.name,
                    table.shape
                );
                assert_eq!(table.slots, switch.table.targets);
                seen += 1;
            }
        }
    }
    // x64_absolute64, x86_absolute32, x86_byte_indexed (the jump table of
    // it); x86_table_in_text's table is in .text, which the data scan
    // does not read.
    assert_eq!(seen, 3);
}

/// With the image's own `.pdata` (x64) or the fixture's ranges (x86),
/// `pointer_tables` reports every jump table the per-function door does,
/// and the data scan does not read them a second time.
#[test]
fn the_whole_image_scan_reports_the_decoded_tables_once() {
    for fixture in jump_table_fixture::all_images() {
        let image = PeImage::load(&fixture.file).unwrap();
        let functions: Vec<PeRuntimeFunction> = if fixture.bits == 64 {
            Vec::new()
        } else {
            fixture
                .switches
                .iter()
                .map(|s| function_of(&image, &fixture, s))
                .collect()
        };
        let tables = pointer_tables::pointer_tables(&image, None, &functions).unwrap();
        let vas: Vec<u64> = tables.iter().map(|t| t.va).collect();
        let unique: BTreeSet<u64> = tables.iter().map(|t| t.va).collect();
        assert_eq!(unique.len(), tables.len(), "{}: {vas:x?}", fixture.name);
        for switch in &fixture.switches {
            let found = decoded_for(&tables, switch);
            match switch.verdict {
                Verdict::NotJumpTable(_) => assert!(found.is_none(), "{}", fixture.name),
                _ => {
                    let table = found.unwrap_or_else(|| {
                        panic!("{}/{}: {tables:#x?}", fixture.name, switch.name)
                    });
                    assert_eq!(table.slots, switch.table.targets);
                    // No data-scan run starts inside it.
                    let end = table.va + (switch.table.len() as u64);
                    for other in &tables {
                        if !matches!(other.shape, TableShape::JumpTable { .. }) {
                            assert!(
                                other.va < table.va || other.va >= end,
                                "{}/{}: a run at {:#x} inside the decoded table",
                                fixture.name,
                                switch.name,
                                other.va
                            );
                        }
                    }
                }
            }
        }
        let mut sorted = vas.clone();
        sorted.sort_unstable();
        assert_eq!(vas, sorted, "{}: sorted by VA", fixture.name);
    }
}

/// The pointer tables of `image` through every door R1 left (task R1, review
/// F1): the old one, a [`ParsedImage`] that reads each directory itself, and
/// one whose exception, export and import directories were read first and
/// handed in. Each is `(door, tables)`; the diagnostics are compared too.
fn every_door(image: &PeImage) -> Vec<(&'static str, Vec<PtrTable>)> {
    use rdex::parsed_image::ParsedImage;
    let old = pointer_tables::pointer_tables_with_diagnostics(image, None, &[]).unwrap();
    let shared =
        pointer_tables::pointer_tables_from_parsed(&ParsedImage::new(image), None, &[]).unwrap();
    let pdata = rdex::pe_exception::read_pe_exception_directory_typed(image).unwrap();
    let exports = rdex::pe_exports::read_pe_exports_typed(image).unwrap();
    let (imports, notes) = rdex::pe_imports::read_pe_imports_with_notes_typed(image).unwrap();
    let parsed = ParsedImage::new(image)
        .with_exception_directory(&pdata[..])
        .with_exports(&exports[..])
        .with_imports(&imports[..], &notes[..]);
    assert!(parsed.discarded().is_empty(), "{:?}", parsed.discarded());
    let handed = pointer_tables::pointer_tables_from_parsed(&parsed, None, &[]).unwrap();
    assert_eq!(format!("{:?}", old.1), format!("{:?}", shared.1));
    assert_eq!(format!("{:?}", old.1), format!("{:?}", handed.1));
    vec![
        ("old", old.0),
        ("shared", shared.0),
        ("handed in", handed.0),
    ]
}

/// Task R1 (review F1): the Itanium images whose `__cxxabiv1` vtables are
/// **imported** find every vtable through the IAT slots the import
/// directory names — the path `Module::from_parsed` builds from the
/// context's imports (`import_slots`). A context that lost the imports
/// finds no typeinfo, so no vtable. Pinned through every door.
#[test]
fn an_imported_itanium_vtable_is_found_through_the_iat_through_every_door() {
    let mut checked = 0;
    for expected in rtti_fixture::all_images() {
        if expected.abi != rtti_fixture::ExpectedAbi::Itanium || expected.cxxabi_imports.is_empty()
        {
            continue;
        }
        let image = PeImage::load(&expected.file).unwrap();
        for (door, tables) in every_door(&image) {
            for vtable in &expected.vtables {
                if matches!(
                    vtable.kind,
                    rtti_fixture::ExpectedVTableKind::Construction { .. }
                ) {
                    continue;
                }
                let table = tables
                    .iter()
                    .find(|t| t.va == vtable.va)
                    .unwrap_or_else(|| {
                        panic!(
                            "{} ({door}): no table at {} ({:#x})",
                            expected.name, vtable.symbol, vtable.va
                        )
                    });
                assert!(
                    matches!(table.shape, TableShape::ItaniumVTable { .. }),
                    "{} ({door}): {} is {:?}",
                    expected.name,
                    vtable.symbol,
                    table.shape
                );
                assert_eq!(table.slots, vtable.slots, "{} ({door})", expected.name);
                checked += 1;
            }
        }
    }
    assert!(checked > 0, "no imported Itanium image in the fixtures");
}

/// The RTTI fixtures: every vtable Task 6 recovers is a table with the
/// shape naming its class, the C-style COM object with its IID beside it
/// is a `ComVTable` naming `IUnknown`, the one whose IID is elsewhere is
/// not COM at all, every RTTI object and VTT is claimed, and the Rust
/// image's slice and refused headers are what the fixture says.
#[test]
fn the_rtti_fixtures_tables_have_the_shape_their_headers_state() {
    for expected in rtti_fixture::all_images() {
        let name = expected.name.clone();
        let image = PeImage::load(&expected.file).unwrap();
        let info = rtti::recover_types(&image, None).unwrap();
        let (tables, diagnostics) =
            pointer_tables::pointer_tables_with_diagnostics(&image, Some(&info), &[]).unwrap();
        eprintln!("{name}: {} table(s)\n{diagnostics}", tables.len());
        let at = |va: u64| tables.iter().find(|t| t.va == va);
        // Every vtable, whole, with its class.
        for vtable in &info.vtables {
            let table = at(vtable.va).unwrap_or_else(|| panic!("{name}: {:#x}", vtable.va));
            assert_eq!(
                table.slots,
                vtable.slots.iter().map(|s| s.va).collect::<Vec<_>>(),
                "{name}"
            );
            match (&vtable.header, &table.shape) {
                (
                    rtti::VTableHeader::Msvc(header),
                    TableShape::MsvcVTable {
                        col_va,
                        class,
                        vtable: id,
                    },
                ) => {
                    assert_eq!(*col_va, header.col_va);
                    assert_eq!(*class, vtable.class);
                    assert_eq!(*id, Some(vtable.id));
                }
                (
                    rtti::VTableHeader::Itanium(header),
                    TableShape::ItaniumVTable {
                        typeinfo_va,
                        class,
                        vtable: id,
                    },
                ) => {
                    assert_eq!(*typeinfo_va, header.typeinfo_va);
                    assert_eq!(*class, vtable.class);
                    assert_eq!(*id, Some(vtable.id));
                }
                (
                    rtti::VTableHeader::Rust(header),
                    TableShape::RustVTable {
                        size,
                        align,
                        methods,
                        drop_in_place,
                        trait_vptrs,
                    },
                ) => {
                    assert_eq!((*size, *align), (header.size, header.align));
                    assert_eq!(*drop_in_place, header.drop_in_place);
                    assert_eq!(
                        (*methods + *trait_vptrs) as usize,
                        vtable.slots.len(),
                        "{name}"
                    );
                }
                (header, shape) => panic!("{name}: {header:?} became {shape:?}"),
            }
        }
        // The fixture's own vtables, by address, with the fixture's slots.
        for vtable in &expected.vtables {
            if matches!(
                vtable.kind,
                rtti_fixture::ExpectedVTableKind::Construction { .. }
            ) && info.vtable_at(vtable.va).is_none()
            {
                continue;
            }
            let table = at(vtable.va).unwrap_or_else(|| panic!("{name}: {:#x}", vtable.va));
            assert_eq!(table.slots, vtable.slots, "{name}: {}", vtable.symbol);
            // J8 (review I-7): the table's words begin at its header — the
            // COL pointer (MSVC); offset_to_top and typeinfo, after the
            // vcall and vbase offsets (Itanium C++ ABI §2.5.2).
            let w = if image.is_64_bit() { 8 } else { 4 };
            assert_eq!(
                table.header_va,
                vtable.va - w * vtable.header_words as u64,
                "{name}: {}: the header starts {} word(s) before the address point",
                vtable.symbol,
                vtable.header_words
            );
        }
        // Every RTTI descriptor object claimed: no table starts inside one
        // (a `_ZTV`/`_ZTC`/`_ZTT` object *is* a table — its vtables and the
        // VTT are reported above).
        for class in &expected.classes {
            for object in class.rtti_objects.iter().filter(|o| {
                !matches!(
                    o.kind,
                    rtti_fixture::RttiKind::VTableGroup
                        | rtti_fixture::RttiKind::ConstructionVTable
                        | rtti_fixture::RttiKind::Vtt
                )
            }) {
                for table in &tables {
                    assert!(
                        table.va < object.va || table.va >= object.va + object.len as u64,
                        "{name}: a table at {:#x} inside {}",
                        table.va,
                        object.symbol
                    );
                }
            }
        }
        // The VTT.
        if let Some((vtt, entries)) = &expected.vtt {
            let table = at(*vtt).unwrap_or_else(|| panic!("{name}: the VTT"));
            assert!(matches!(table.shape, TableShape::Vtt { class: Some(_) }));
            assert_eq!(&table.slots, entries, "{name}: the VTT's address points");
        }
        // COM, under the fix-round-1 ruling on the fixture's adjudication
        // ("a C-style COM object's IID within 64 bytes of its lpVtbl"): a
        // `ComVTable` is claimed only where slot 0's code compares the
        // requested IID against IID constants (task 6b review I-4 — the
        // proximity rule was fitted to this fixture and recognised nothing
        // on a real binary). Both objects' slot 0 is a stub that loads a tag
        // and returns, so neither is claimed; each is the run of code slots
        // it is, and no table names the IID beside or away from it.
        for com in &expected.com {
            let table = at(com.vtable_va).unwrap_or_else(|| panic!("{name}: {}", com.name));
            assert_eq!(table.slots, com.slots, "{name}: {}", com.name);
            assert!(
                matches!(
                    table.shape,
                    TableShape::FnSlice { .. } | TableShape::Unknown { .. }
                ),
                "{name}: {}: slot 0 compares no IID, so no COM claim: {:?}",
                com.name,
                table.shape
            );
            for iid in [com.iid_va, com.iid_elsewhere_va].into_iter().flatten() {
                assert!(
                    !tables.iter().any(|t| match &t.shape {
                        TableShape::ComVTable { iids, .. } => iids.iter().any(|i| i.va == iid),
                        _ => false,
                    }),
                    "{name}: {}: the IID at {iid:#x} is named by a COM claim",
                    com.name
                );
            }
        }
        // The Rust image's function slice, and what a refused header leaves.
        for (va, slots) in &expected.fn_slices {
            let table = at(*va).unwrap_or_else(|| panic!("{name}: the slice at {va:#x}"));
            assert_eq!(
                table.shape,
                TableShape::FnSlice {
                    len: 3,
                    origin: None
                },
                "{name}"
            );
            assert_eq!(&table.slots, slots);
            assert_eq!(table.ended_by, TableEnd::NextTable { at: va + 24 });
        }
        for rust in &expected.rust_tables {
            if rust.name == "bad_align_3" {
                // "a run of one code slot ended by NonPointer { at: va + 8,
                // value: 16 } (and a separate run of two code slots after the
                // header words)". A run of one is a lone code pointer, not a
                // table (fix round 1, review M-6: a table is two or more
                // slots; kernelbase.dll's 53,857 one-slot "slices" were
                // lone pointers), counted in the summary instead.
                assert!(
                    at(rust.va).is_none(),
                    "{name}: bad_align_3's one code slot is a lone pointer, not a table"
                );
                let second = at(rust.va + 24).unwrap();
                assert_eq!(second.slots.len(), 2);
                assert_eq!(
                    second.shape,
                    TableShape::FnSlice {
                        len: 2,
                        origin: None
                    }
                );
            }
        }
        // Sorted, and no two tables start at one word.
        for pair in tables.windows(2) {
            assert!(pair[0].va < pair[1].va, "{name}: {:#x}", pair[1].va);
        }
    }
}

/// Shapes the blind fixture does not lay, each built here with `code_asm`
/// and, where the shape is a switch, executed by the engine: a table with
/// null entries (MSVC's holes), a bound set by a mask, a bound on the
/// branch *to* the table's block, an image base the dispatch's own block
/// does not set (read on the MSVC idiom's hypothesis — and refused when the
/// hypothesis is wrong), a leaf function with no `RUNTIME_FUNCTION`, and
/// the COM rule's three halves.
mod synthetic {
    use super::*;
    use iced_x86::code_asm::*;
    use iced_x86::{BlockEncoderOptions, Code, IcedError, Instruction, MemoryOperand};
    use pe_fixture::{
        DATA_RVA, Exported, PDATA_RVA, PREFERRED_BASE_64, RDATA_RVA, Section, TEXT_RVA,
        build_exception_blob, build_export_blob, write32, write64,
    };
    use remu64::memory::MemoryTrait;
    use remu64::{Engine, EngineMode, HookAction, HookManager, OwnedMemory, Permission, Register};

    const BASE: u64 = PREFERRED_BASE_64;
    const TABLE: u32 = RDATA_RVA + 0x100;
    const UNWIND: u32 = RDATA_RVA + 0x800;

    fn assemble(
        build: impl FnOnce(&mut CodeAssembler) -> Result<Vec<CodeLabel>, IcedError>,
    ) -> (Vec<u8>, Vec<u64>) {
        let mut a = CodeAssembler::new(64).unwrap();
        let labels = build(&mut a).unwrap();
        let result = a
            .assemble_options(
                BASE + u64::from(TEXT_RVA),
                BlockEncoderOptions::RETURN_NEW_INSTRUCTION_OFFSETS,
            )
            .unwrap();
        let addresses = labels.iter().map(|l| result.label_ip(l).unwrap()).collect();
        (result.inner.code_buffer, addresses)
    }

    fn lea_rip(
        a: &mut CodeAssembler,
        reg: iced_x86::Register,
        target: u64,
    ) -> Result<(), IcedError> {
        a.add_instruction(Instruction::with2(
            Code::Lea_r64_m,
            reg,
            MemoryOperand::with_base_displ_size(iced_x86::Register::RIP, target as i64, 8),
        )?)
    }

    fn rva(va: u64) -> u32 {
        (va - BASE) as u32
    }

    /// An x64 image: the code, `.rdata` with an empty `UNWIND_INFO`, an
    /// optional `.data`, and `.pdata` entries for `functions` (VA ranges).
    fn image(
        code: Vec<u8>,
        rdata: Vec<u8>,
        data: Option<Vec<u8>>,
        functions: &[(u64, u64)],
    ) -> Vec<u8> {
        image_fixture(code, rdata, data, functions).build()
    }

    /// [`image`] as a builder, for a test that adds a directory to it.
    fn image_fixture(
        code: Vec<u8>,
        mut rdata: Vec<u8>,
        data: Option<Vec<u8>>,
        functions: &[(u64, u64)],
    ) -> pe_fixture::Fixture {
        rdata.resize(0x900, 0);
        rdata[(UNWIND - RDATA_RVA) as usize] = 1;
        let entries: Vec<(u32, u32, u32)> = functions
            .iter()
            .map(|&(b, e)| (rva(b), rva(e), UNWIND))
            .collect();
        let mut fixture = pe_fixture::Fixture::x64()
            .section(Section::text(code))
            .section(Section::rdata(rdata));
        if let Some(data) = data {
            fixture = fixture.section(Section::data(data));
        }
        if !entries.is_empty() {
            fixture = fixture.exception_directory(PDATA_RVA, &build_exception_blob(&entries));
        }
        fixture
    }

    fn rva_table(targets: &[u64]) -> Vec<u8> {
        let mut rdata = vec![0u8; 0x900];
        for (i, t) in targets.iter().enumerate() {
            write32(
                &mut rdata,
                (TABLE - RDATA_RVA) as usize + 4 * i,
                if *t == 0 { 0 } else { rva(*t) },
            );
        }
        rdata
    }

    struct Reach {
        dispatch: u64,
        previous: Option<u64>,
        reached: Option<u64>,
    }

    impl HookManager<OwnedMemory> for Reach {
        fn on_code(
            &mut self,
            _engine: &mut Engine<OwnedMemory>,
            address: u64,
            _size: usize,
        ) -> remu64::Result<HookAction> {
            if self.previous == Some(self.dispatch) {
                self.reached = Some(address);
                return Ok(HookAction::Stop);
            }
            self.previous = Some(address);
            Ok(HookAction::Continue)
        }
    }

    /// Execute from `entry` with `ecx = index`; what the jump at `dispatch`
    /// reached.
    fn run(file: &[u8], entry: u64, index: u32, dispatch: u64) -> Option<u64> {
        let image = PeImage::load(file).unwrap();
        let mut engine = Engine::new(EngineMode::Mode64);
        image.map_into(&mut engine.memory).unwrap();
        let (stack, sentinel) = (0x7000_0000u64, 0x7fff_ffff_0000u64);
        engine
            .memory
            .map(stack, 0x2000, Permission::READ | Permission::WRITE)
            .unwrap();
        engine
            .memory
            .write(stack + 0x1000, &sentinel.to_le_bytes())
            .unwrap();
        engine.reg_write(Register::RSP, stack + 0x1000);
        engine.reg_write(Register::RCX, u64::from(index));
        let mut reach = Reach {
            dispatch,
            previous: None,
            reached: None,
        };
        engine
            .emu_start_with_hooks(entry, sentinel, 0, 1000, &mut reach)
            .unwrap();
        reach.reached
    }

    /// The one dispatch site of a table read by one dispatch.
    fn only_site(table: &PtrTable) -> &JumpSite {
        let TableShape::JumpTable { sites, .. } = &table.shape else {
            panic!("{:?}", table.shape)
        };
        assert_eq!(sites.len(), 1, "{sites:#x?}");
        &sites[0]
    }

    fn only_jump_table(tables: &[PtrTable]) -> &PtrTable {
        let jumps: Vec<&PtrTable> = tables
            .iter()
            .filter(|t| matches!(t.shape, TableShape::JumpTable { .. }))
            .collect();
        assert_eq!(jumps.len(), 1, "{tables:#x?}");
        jumps[0]
    }

    /// The MSVC RVA dispatch with `cases` arms after a `cmp ecx, cases-1;
    /// ja`. Labels: `[entry, jump, end, arm_0..]`.
    fn msvc_switch(cases: u32) -> (Vec<u8>, Vec<u64>) {
        assemble(|a| msvc_switch_in(a, cases))
    }

    /// [`msvc_switch`]'s code, emitted into `a` wherever it stands.
    fn msvc_switch_in(a: &mut CodeAssembler, cases: u32) -> Result<Vec<CodeLabel>, IcedError> {
        {
            let mut entry = a.create_label();
            let mut jump = a.create_label();
            let mut end = a.create_label();
            let mut default = a.create_label();
            let mut arms: Vec<CodeLabel> = (0..cases).map(|_| a.create_label()).collect();
            a.set_label(&mut entry)?;
            a.cmp(ecx, (cases - 1) as i32)?;
            a.ja(default)?;
            a.mov(ecx, ecx)?;
            lea_rip(a, iced_x86::Register::RDX, BASE)?;
            a.mov(eax, dword_ptr(rdx + rcx * 4 + TABLE as i32))?;
            a.add(rax, rdx)?;
            a.set_label(&mut jump)?;
            a.jmp(rax)?;
            for (i, arm) in arms.iter_mut().enumerate() {
                a.set_label(arm)?;
                a.mov(eax, 0x5000 + i as u32)?;
                a.ret()?;
            }
            a.set_label(&mut default)?;
            a.mov(eax, 0xDEFAu32)?;
            a.ret()?;
            a.set_label(&mut end)?;
            a.nop()?;
            let mut labels = vec![entry, jump, end];
            labels.extend(arms);
            Ok(labels)
        }
    }

    /// Task R1 (review F1): an **export** is what bounds a leaf function's
    /// range. The leaf has no `RUNTIME_FUNCTION`; before it, a `ret` and
    /// filler open the section, so without the export the range would begin
    /// at the section (`ExtentEvidence::Section`). The export read through
    /// the parsed-image context (`Module::from_parsed`) moves the begin to
    /// the leaf's entry; `.pdata` (the framed function after it) ends it.
    /// Pinned through every door.
    #[test]
    fn an_export_bounds_a_leaf_function_s_jump_table_through_every_door() {
        let (mut code, l) = assemble(|a| {
            a.ret()?;
            for _ in 0..15 {
                a.int3()?;
            }
            msvc_switch_in(a, 4)
        });
        let framed = BASE + u64::from(TEXT_RVA) + code.len() as u64;
        code.extend_from_slice(&[0x48, 0x83, 0xEC, 0x28, 0x48, 0x83, 0xC4, 0x28, 0xC3]);
        assert!(
            l[0] > BASE + u64::from(TEXT_RVA),
            "the leaf is not the section's start"
        );
        let file = image_fixture(code, rva_table(&l[3..7]), None, &[(framed, framed + 9)])
            .exports(&build_export_blob(
                DATA_RVA,
                "leaf.dll",
                1,
                &[(Some("Leaf"), Exported::Rva(rva(l[0])))],
            ))
            .build();
        let pe = PeImage::load(&file).unwrap();
        for (door, tables) in every_door(&pe) {
            let table = only_jump_table(&tables);
            assert_eq!(
                only_site(table).function,
                FunctionExtent::Derived {
                    range: (l[0], framed),
                    begin: ExtentEvidence::Export,
                    end: ExtentEvidence::PdataBegin,
                },
                "{door}"
            );
            assert_eq!(table.slots, l[3..7], "{door}");
        }
    }

    /// MSVC writes 0 for a case the code before the dispatch excluded: a
    /// hole is not a target (it is not code: RVA 0 is the headers), the
    /// invariant holds over the rest, and a table of nothing but holes is
    /// not a table.
    #[test]
    fn a_null_entry_is_a_hole_and_a_table_of_holes_is_refused() {
        let (code, l) = msvc_switch(4);
        let function = [(l[0], l[2])];
        let file = image(
            code.clone(),
            rva_table(&[l[3], 0, l[5], l[6]]),
            None,
            &function,
        );
        let pe = PeImage::load(&file).unwrap();
        let (tables, _) = pointer_tables::pointer_tables_with_diagnostics(&pe, None, &[]).unwrap();
        let table = only_jump_table(&tables);
        assert_eq!(table.slots, vec![l[3], 0, l[5], l[6]]);
        let TableShape::JumpTable { holes, .. } = &table.shape else {
            unreachable!()
        };
        assert_eq!(holes, &[1], "entry 1 is the hole");
        for i in [0u32, 2, 3] {
            assert_eq!(run(&file, l[0], i, l[1]), Some(table.slots[i as usize]));
        }
        let file = image(code, rva_table(&[0, 0, 0, 0]), None, &function);
        let pe = PeImage::load(&file).unwrap();
        let (tables, diagnostics) =
            pointer_tables::pointer_tables_with_diagnostics(&pe, None, &[]).unwrap();
        assert!(
            !tables
                .iter()
                .any(|t| matches!(t.shape, TableShape::JumpTable { .. })),
            "{tables:#x?}"
        );
        assert!(
            diagnostics
                .by_code("PE0060")
                .iter()
                .any(|d| d.message.contains("holds no target at all")),
            "{diagnostics}"
        );
    }

    /// `and ecx, 3` bounds the index as surely as `cmp`/`ja` (rustc's
    /// lowering of a match on `x & 3`).
    #[test]
    fn a_mask_is_a_bound() {
        let (code, l) = assemble(|a| {
            let mut entry = a.create_label();
            let mut jump = a.create_label();
            let mut end = a.create_label();
            let mut arms: Vec<CodeLabel> = (0..4).map(|_| a.create_label()).collect();
            a.set_label(&mut entry)?;
            a.and(ecx, 3)?;
            lea_rip(a, iced_x86::Register::RDX, BASE)?;
            a.mov(eax, dword_ptr(rdx + rcx * 4 + TABLE as i32))?;
            a.add(rax, rdx)?;
            a.set_label(&mut jump)?;
            a.jmp(rax)?;
            for (i, arm) in arms.iter_mut().enumerate() {
                a.set_label(arm)?;
                a.mov(eax, 0x5000 + i as u32)?;
                a.ret()?;
            }
            a.set_label(&mut end)?;
            a.nop()?;
            let mut labels = vec![entry, jump, end];
            labels.extend(arms);
            Ok(labels)
        });
        let file = image(code, rva_table(&l[3..7]), None, &[(l[0], l[2])]);
        let pe = PeImage::load(&file).unwrap();
        let tables = pointer_tables::pointer_tables(&pe, None, &[]).unwrap();
        let table = only_jump_table(&tables);
        let index = &only_site(table).index;
        assert_eq!(
            (index.bound, index.bias, index.index_register.as_str()),
            (3, 0, "ecx")
        );
        assert_eq!(index.bound_source, BoundSource::Mask);
        for i in 0..8u32 {
            assert_eq!(
                run(&file, l[0], i, l[1]),
                Some(table.slots[(i & 3) as usize])
            );
        }
    }

    /// The bound on the branch *to* the table's block: `cmp ecx, 3; jbe
    /// block`, the default arm falling through.
    #[test]
    fn a_bound_on_the_branch_to_the_table_is_read() {
        let (code, l) = assemble(|a| {
            let mut entry = a.create_label();
            let mut jump = a.create_label();
            let mut end = a.create_label();
            let mut block = a.create_label();
            let mut arms: Vec<CodeLabel> = (0..4).map(|_| a.create_label()).collect();
            a.set_label(&mut entry)?;
            a.cmp(ecx, 3)?;
            a.jbe(block)?;
            a.mov(eax, 0xDEFAu32)?;
            a.ret()?;
            a.set_label(&mut block)?;
            a.mov(ecx, ecx)?;
            lea_rip(a, iced_x86::Register::RDX, BASE)?;
            a.mov(eax, dword_ptr(rdx + rcx * 4 + TABLE as i32))?;
            a.add(rax, rdx)?;
            a.set_label(&mut jump)?;
            a.jmp(rax)?;
            for (i, arm) in arms.iter_mut().enumerate() {
                a.set_label(arm)?;
                a.mov(eax, 0x5000 + i as u32)?;
                a.ret()?;
            }
            a.set_label(&mut end)?;
            a.nop()?;
            let mut labels = vec![entry, jump, end];
            labels.extend(arms);
            Ok(labels)
        });
        let file = image(code, rva_table(&l[3..7]), None, &[(l[0], l[2])]);
        let pe = PeImage::load(&file).unwrap();
        let tables = pointer_tables::pointer_tables(&pe, None, &[]).unwrap();
        let table = only_jump_table(&tables);
        let index = &only_site(table).index;
        assert_eq!(index.bound, 3);
        assert_eq!(index.bound_source, BoundSource::CompareToBlock);
        for i in 0..6u32 {
            let expected = (i <= 3).then(|| table.slots[i as usize]);
            assert_eq!(run(&file, l[0], i, l[1]), expected, "index {i}");
        }
    }

    /// The base register is set outside the dispatch's block and written
    /// with something else elsewhere in the function: the table is read on
    /// the MSVC idiom's hypothesis and says so — and when the hypothesis is
    /// wrong (the table's words are not RVAs into the function), it is
    /// refused by the invariant, not reported.
    #[test]
    fn an_inferred_base_is_flagged_and_held_to_the_invariant() {
        let (code, l) = assemble(|a| {
            let mut entry = a.create_label();
            let mut jump = a.create_label();
            let mut end = a.create_label();
            let mut block = a.create_label();
            let mut default = a.create_label();
            let mut arms: Vec<CodeLabel> = (0..4).map(|_| a.create_label()).collect();
            a.set_label(&mut entry)?;
            lea_rip(a, iced_x86::Register::R15, BASE)?;
            a.jmp(block)?;
            // Another path writes r15 with something else.
            a.mov(r15, rax)?;
            a.ret()?;
            a.set_label(&mut block)?;
            a.cmp(ecx, 3)?;
            a.ja(default)?;
            a.mov(eax, ecx)?;
            a.mov(ecx, dword_ptr(r15 + rax * 4 + TABLE as i32))?;
            a.add(rcx, r15)?;
            a.set_label(&mut jump)?;
            a.jmp(rcx)?;
            for (i, arm) in arms.iter_mut().enumerate() {
                a.set_label(arm)?;
                a.mov(eax, 0x5000 + i as u32)?;
                a.ret()?;
            }
            a.set_label(&mut default)?;
            a.mov(eax, 0xDEFAu32)?;
            a.ret()?;
            a.set_label(&mut end)?;
            a.nop()?;
            let mut labels = vec![entry, jump, end];
            labels.extend(arms);
            Ok(labels)
        });
        let function = [(l[0], l[2])];
        let file = image(code.clone(), rva_table(&l[3..7]), None, &function);
        let pe = PeImage::load(&file).unwrap();
        let tables = pointer_tables::pointer_tables(&pe, None, &[]).unwrap();
        let table = only_jump_table(&tables);
        let base_inferred = only_site(table).base_inferred;
        assert!(
            base_inferred,
            "the base was not seen set: the table must say so"
        );
        for i in 0..4u32 {
            assert_eq!(run(&file, l[0], i, l[1]), Some(table.slots[i as usize]));
        }
        // The same code over a table of words that are not RVAs into it.
        let mut wrong = rva_table(&[]);
        for i in 0..4 {
            write32(
                &mut wrong,
                (TABLE - RDATA_RVA) as usize + 4 * i,
                0x0000_0800 + i as u32,
            );
        }
        let file = image(code, wrong, None, &function);
        let pe = PeImage::load(&file).unwrap();
        let (tables, diagnostics) =
            pointer_tables::pointer_tables_with_diagnostics(&pe, None, &[]).unwrap();
        assert!(
            !tables
                .iter()
                .any(|t| matches!(t.shape, TableShape::JumpTable { .. })),
            "a wrong hypothesis must be refused: {tables:#x?}"
        );
        assert_eq!(diagnostics.by_code("PE0060").len(), 1, "{diagnostics}");
    }

    /// rustc's debug shape: the index is spilled from a copy of `eax`,
    /// `sub eax, N; ja` checks `eax`, and the index is reloaded from the
    /// spill slot — the comparison bounds the index because `eax` still
    /// held the spilled value when it ran. Change `eax` between the copy
    /// and the comparison and the comparison is of something else: no
    /// bound, no table, named.
    #[test]
    fn a_comparison_of_the_spilled_register_bounds_the_reloaded_index() {
        let build = |clobber: bool| {
            assemble(|a| {
                let mut entry = a.create_label();
                let mut jump = a.create_label();
                let mut end = a.create_label();
                let mut default = a.create_label();
                let mut arms: Vec<CodeLabel> = (0..4).map(|_| a.create_label()).collect();
                a.set_label(&mut entry)?;
                a.sub(rsp, 0x18)?;
                a.mov(eax, ecx)?;
                a.mov(ecx, eax)?;
                if clobber {
                    a.add(eax, 5)?;
                }
                a.mov(qword_ptr(rsp + 8), rcx)?;
                a.sub(eax, 3)?;
                a.ja(default)?;
                a.mov(rcx, qword_ptr(rsp + 8))?;
                lea_rip(a, iced_x86::Register::RDX, BASE)?;
                a.mov(eax, dword_ptr(rdx + rcx * 4 + TABLE as i32))?;
                a.add(rax, rdx)?;
                a.set_label(&mut jump)?;
                a.jmp(rax)?;
                for (i, arm) in arms.iter_mut().enumerate() {
                    a.set_label(arm)?;
                    a.mov(eax, 0x5000 + i as u32)?;
                    a.add(rsp, 0x18)?;
                    a.ret()?;
                }
                a.set_label(&mut default)?;
                a.mov(eax, 0xDEFAu32)?;
                a.add(rsp, 0x18)?;
                a.ret()?;
                a.set_label(&mut end)?;
                a.nop()?;
                let mut labels = vec![entry, jump, end];
                labels.extend(arms);
                Ok(labels)
            })
        };
        let (code, l) = build(false);
        let file = image(code, rva_table(&l[3..7]), None, &[(l[0], l[2])]);
        let pe = PeImage::load(&file).unwrap();
        let tables = pointer_tables::pointer_tables(&pe, None, &[]).unwrap();
        let table = only_jump_table(&tables);
        let index = &only_site(table).index;
        assert_eq!((index.bound, index.index_register.as_str()), (3, "ecx"));
        assert_eq!(index.bound_source, BoundSource::SpilledRegister);
        for i in 0..6u32 {
            let expected = (i <= 3).then(|| table.slots[i as usize]);
            assert_eq!(run(&file, l[0], i, l[1]), expected, "index {i}");
        }
        let (code, l) = build(true);
        let file = image(code, rva_table(&l[3..7]), None, &[(l[0], l[2])]);
        let pe = PeImage::load(&file).unwrap();
        let (tables, diagnostics) =
            pointer_tables::pointer_tables_with_diagnostics(&pe, None, &[]).unwrap();
        assert!(
            !tables
                .iter()
                .any(|t| matches!(t.shape, TableShape::JumpTable { .. })),
            "eax was changed after the spill: {tables:#x?}"
        );
        assert_eq!(diagnostics.by_code("PE0061").len(), 1, "{diagnostics}");
    }

    /// A callee-saved register the function sets to the image base once,
    /// in its prologue, and keeps across a call is **read**, not inferred:
    /// every write to it in the function sets the same address.
    #[test]
    fn a_callee_saved_base_set_once_is_read_not_inferred() {
        let (code, l) = assemble(|a| {
            let mut entry = a.create_label();
            let mut jump = a.create_label();
            let mut end = a.create_label();
            let mut helper = a.create_label();
            let mut default = a.create_label();
            let mut arms: Vec<CodeLabel> = (0..4).map(|_| a.create_label()).collect();
            a.set_label(&mut entry)?;
            lea_rip(a, iced_x86::Register::R15, BASE)?;
            a.call(helper)?;
            a.cmp(ecx, 3)?;
            a.ja(default)?;
            a.mov(eax, ecx)?;
            a.mov(ecx, dword_ptr(r15 + rax * 4 + TABLE as i32))?;
            a.add(rcx, r15)?;
            a.set_label(&mut jump)?;
            a.jmp(rcx)?;
            for (i, arm) in arms.iter_mut().enumerate() {
                a.set_label(arm)?;
                a.mov(eax, 0x5000 + i as u32)?;
                a.ret()?;
            }
            a.set_label(&mut default)?;
            a.mov(eax, 0xDEFAu32)?;
            a.ret()?;
            a.set_label(&mut helper)?;
            a.ret()?;
            a.set_label(&mut end)?;
            a.nop()?;
            let mut labels = vec![entry, jump, end];
            labels.extend(arms);
            Ok(labels)
        });
        let file = image(code, rva_table(&l[3..7]), None, &[(l[0], l[2])]);
        let pe = PeImage::load(&file).unwrap();
        let tables = pointer_tables::pointer_tables(&pe, None, &[]).unwrap();
        let table = only_jump_table(&tables);
        let base_inferred = only_site(table).base_inferred;
        assert!(!base_inferred, "r15 is set once, to the image base");
        for i in 0..4u32 {
            assert_eq!(run(&file, l[0], i, l[1]), Some(table.slots[i as usize]));
        }
    }

    /// A leaf function has no `RUNTIME_FUNCTION`: its switch is decoded in
    /// the code between entries, and the table's site carries the range it
    /// was held to and where each end came from (`.pdata` does not vouch
    /// for it): here the section's start and the next `RUNTIME_FUNCTION`.
    /// Asked for by a caller who found it, the caller's range; asked with a
    /// range that starts inside an entry, refused.
    #[test]
    fn a_leaf_function_s_switch_is_decoded_and_names_the_range_it_was_held_to() {
        let (switch, l) = msvc_switch(4);
        // A second, framed function after it, so `.pdata` is not empty.
        let mut code = switch;
        let framed = BASE + u64::from(TEXT_RVA) + code.len() as u64;
        code.extend_from_slice(&[0x48, 0x83, 0xEC, 0x28, 0x48, 0x83, 0xC4, 0x28, 0xC3]);
        let file = image(
            code.clone(),
            rva_table(&l[3..7]),
            None,
            &[(framed, framed + 9)],
        );
        let pe = PeImage::load(&file).unwrap();
        let tables = pointer_tables::pointer_tables(&pe, None, &[]).unwrap();
        let table = only_jump_table(&tables);
        assert_eq!(
            only_site(table).function,
            FunctionExtent::Derived {
                range: (BASE + u64::from(TEXT_RVA), framed),
                begin: ExtentEvidence::Section,
                end: ExtentEvidence::PdataBegin,
            }
        );
        assert_eq!(table.slots, l[3..7]);
        let leaf = PeRuntimeFunction::from_bytes(
            &[
                rva(l[0]).to_le_bytes(),
                rva(l[2]).to_le_bytes(),
                0u32.to_le_bytes(),
            ]
            .concat()
            .try_into()
            .unwrap(),
        );
        let asked = pointer_tables::jump_tables_in(&pe, &leaf).unwrap();
        assert_eq!(asked.len(), 1);
        assert_eq!(asked[0].slots, table.slots);
        assert_eq!(
            only_site(&asked[0]).function,
            FunctionExtent::Derived {
                range: (l[0], l[2]),
                begin: ExtentEvidence::Caller,
                end: ExtentEvidence::Caller,
            }
        );
        let inside = PeRuntimeFunction::from_bytes(
            &[
                rva(framed + 1).to_le_bytes(),
                rva(framed + 9).to_le_bytes(),
                0u32.to_le_bytes(),
            ]
            .concat()
            .try_into()
            .unwrap(),
        );
        assert!(matches!(
            pointer_tables::jump_tables_in_with_diagnostics(&pe, &inside),
            Err(pointer_tables::PointerTablesError::FunctionNotInImage { .. })
        ));
    }

    /// hierarchy.cpp's `IID_IWidget`: an interface no known table lists.
    const IFOO: [u8; 16] = [
        0xf6, 0xc3, 0x8a, 0x8b, 0x6a, 0x0e, 0x4b, 0x4a, 0x9a, 0x0c, 0x6d, 0x3e, 0x0f, 0x1a, 0x2b,
        0x3c,
    ];

    /// `IID_IUnknown` as a COM header writes it.
    pub(super) const IID_IUNKNOWN: [u8; 16] =
        [0, 0, 0, 0, 0, 0, 0, 0, 0xC0, 0, 0, 0, 0, 0, 0, 0x46];

    /// What [`com_image`] lays, by VA.
    pub(super) struct ComImage {
        pub file: Vec<u8>,
        /// `[QueryInterface, AddRef, Release, Method]`, slot 0 the IID
        /// compare.
        pub full: u64,
        /// `[thunk, AddRef, Release]`, the thunk `sub rcx, 8; jmp qi`.
        pub adjusted: u64,
        /// Slot 0 compares only the first half of the IID.
        pub half: u64,
        /// Slot 0 compares both halves against 16 bytes in `.text`.
        pub in_code: u64,
        /// Slot 0 a stub that returns a tag, the fixture's `com_a` shape.
        pub stub: u64,
        /// Slot 0 compares the IID against one interface's, not
        /// IID_IUnknown's, and answers `CONNECT_E_NOCONNECTION`: a
        /// `FindConnectionPoint`, not a `QueryInterface`.
        pub find_connection_point: u64,
        /// Slot 0 compares the IID against `IFoo`'s and hands the rest on
        /// to `qi` (a base class's `QueryInterface`).
        pub derived: u64,
        pub derived_qi: u64,
        pub ifoo_va: u64,
        /// Slot 0 a framed function that tail-calls out, with the real
        /// QueryInterface directly after it (no padding): its body ends at
        /// its `RUNTIME_FUNCTION`'s end, not in the next function.
        pub tail: u64,
        /// `[derived, qi, AddRef, Release, Method]`: a QI-shaped last method
        /// of the previous vtable, then the vtable (review N-2).
        pub early: u64,
        /// `[qi, uses_rdx, Release, Method]`: slot 1 reads a second
        /// argument, so it is no `AddRef`.
        pub not_add_ref: u64,
        /// `[qi, AddRef, Release, Method, stub, AddRef', Release', Method]`:
        /// the second half is another interface of the same object, its
        /// `AddRef'`/`Release'` thunks to the first's (review N-3).
        pub two_interfaces: u64,
        /// `[derived, fwd QI, fwd AddRef, fwd Release, Method]`: a QI-shaped
        /// last method, then a delegating IUnknown — three slots that hand
        /// their calls to offsets 0, 8, 16 of another object's vtable, and
        /// that read no IID themselves (review N-2).
        pub delegating: u64,
        /// `[qi, AddRef, or_release, Method]`: slot 2 is ole32's `Release`
        /// shape, `or edx, -1; lock xadd [rcx+8], edx` — `or r, -1` sets
        /// the register to all ones whatever it held, a write and not a read
        /// of a second argument (re-review 2, O2).
        pub or_release: u64,
        /// `[qi, AddRef, and_release, Method]`: slot 2 sets `edx` by
        /// `and edx, 0` — zero whatever it held, which iced reports as a
        /// read of `edx` (re-review 3, A4).
        pub and_release: u64,
        /// `[qi, uses_r8, Release, Method]`: slot 1 reads `r8`, the third
        /// integer argument under the Win64 convention (re-review 2, O1).
        pub reads_r8: u64,
        /// `[qi, AddRef, uses_r9, Method]`: slot 2 reads `r9`, the fourth
        /// (re-review 2, O1).
        pub reads_r9: u64,
        /// `[qi, after_call, Release, Method]`: slot 1 reads `edx` only
        /// after a `call`, which clobbers the volatile `rdx`, `r8`, `r9` —
        /// what it reads is the callee's, not an argument (re-review 2, O3).
        pub after_call: u64,
        pub qi: u64,
        pub thunk: u64,
        pub iid_va: u64,
    }

    /// An x64 image of seventeen vtables in `.rdata` (twelve at 0x40-byte
    /// strides from its start, five more past the IIDs at 0x500), one per
    /// case of the code-derived COM rule, each behind and before a zero
    /// word.
    pub(super) fn com_image() -> ComImage {
        let iid_va = BASE + u64::from(RDATA_RVA) + 0x400;
        let ifoo_va = BASE + u64::from(RDATA_RVA) + 0x420;
        let rip_q = |target: u64| {
            MemoryOperand::with_base_displ_size(iced_x86::Register::RIP, target as i64, 8)
        };
        let (code, l) = assemble(|a| {
            let mut qi = a.create_label();
            let mut no = a.create_label();
            let mut thunk = a.create_label();
            let mut half = a.create_label();
            let mut in_code = a.create_label();
            let mut in_code_no = a.create_label();
            let mut code_iid = a.create_label();
            let mut code_iid_hi = a.create_label();
            let mut stub = a.create_label();
            let mut find = a.create_label();
            let mut find_no = a.create_label();
            let mut derived = a.create_label();
            let mut derived_base = a.create_label();
            let mut uses_rdx = a.create_label();
            let mut or_release = a.create_label();
            let mut and_release = a.create_label();
            let mut uses_r8 = a.create_label();
            let mut uses_r9 = a.create_label();
            let mut after_call = a.create_label();
            let mut fwd_qi = a.create_label();
            let mut fwd_add_ref = a.create_label();
            let mut fwd_release = a.create_label();
            let mut add_ref_thunk = a.create_label();
            let mut release_thunk = a.create_label();
            let mut add_ref = a.create_label();
            let mut release = a.create_label();
            let mut method = a.create_label();
            let mut end = a.create_label();
            let mut tail = a.create_label();
            // A framed function that tail-calls AddRef, laid right before
            // the QueryInterface.
            a.set_label(&mut tail)?;
            a.sub(rsp, 0x28)?;
            a.add(rsp, 0x28)?;
            a.jmp(add_ref)?;
            // The QueryInterface: both halves of *riid against IID_IUnknown.
            a.set_label(&mut qi)?;
            a.mov(rax, qword_ptr(rdx))?;
            a.add_instruction(Instruction::with2(
                Code::Sub_r64_rm64,
                iced_x86::Register::RAX,
                rip_q(iid_va),
            )?)?;
            a.jne(no)?;
            a.mov(rax, qword_ptr(rdx + 8))?;
            a.add_instruction(Instruction::with2(
                Code::Sub_r64_rm64,
                iced_x86::Register::RAX,
                rip_q(iid_va + 8),
            )?)?;
            a.jne(no)?;
            a.mov(qword_ptr(r8), rcx)?;
            a.xor(eax, eax)?;
            a.ret()?;
            a.set_label(&mut no)?;
            a.mov(qword_ptr(r8), 0)?;
            a.mov(eax, 0x8000_4002u32)?;
            a.ret()?;
            // The adjustor thunk.
            a.set_label(&mut thunk)?;
            a.sub(rcx, 8)?;
            a.jmp(qi)?;
            // Only the first half compared.
            a.set_label(&mut half)?;
            a.mov(rax, qword_ptr(rdx))?;
            a.add_instruction(Instruction::with2(
                Code::Cmp_r64_rm64,
                iced_x86::Register::RAX,
                rip_q(iid_va),
            )?)?;
            a.mov(eax, 0x8000_4002u32)?;
            a.ret()?;
            // Both halves, against bytes in the code section.
            a.set_label(&mut in_code)?;
            a.mov(rax, qword_ptr(rdx))?;
            a.cmp(rax, qword_ptr(code_iid))?;
            a.jne(in_code_no)?;
            a.mov(rax, qword_ptr(rdx + 8))?;
            a.cmp(rax, qword_ptr(code_iid_hi))?;
            a.set_label(&mut in_code_no)?;
            a.mov(eax, 0x8000_4002u32)?;
            a.ret()?;
            a.set_label(&mut code_iid)?;
            a.db(&IID_IUNKNOWN[..8])?;
            a.set_label(&mut code_iid_hi)?;
            a.db(&IID_IUNKNOWN[8..])?;
            // The fixture's stub.
            a.set_label(&mut stub)?;
            a.mov(eax, 0xC0A0u32)?;
            a.ret()?;
            // FindConnectionPoint(riid, ppCP): IFoo only.
            a.set_label(&mut find)?;
            a.mov(rax, qword_ptr(rdx))?;
            a.add_instruction(Instruction::with2(
                Code::Sub_r64_rm64,
                iced_x86::Register::RAX,
                rip_q(ifoo_va),
            )?)?;
            a.jne(find_no)?;
            a.mov(rax, qword_ptr(rdx + 8))?;
            a.add_instruction(Instruction::with2(
                Code::Sub_r64_rm64,
                iced_x86::Register::RAX,
                rip_q(ifoo_va + 8),
            )?)?;
            a.jne(find_no)?;
            a.mov(qword_ptr(r8), rcx)?;
            a.xor(eax, eax)?;
            a.ret()?;
            a.set_label(&mut find_no)?;
            a.mov(eax, 0x8004_0200u32)?;
            a.ret()?;
            // A derived QueryInterface: IFoo here, the rest to the base's.
            a.set_label(&mut derived)?;
            a.mov(rax, qword_ptr(rdx))?;
            a.add_instruction(Instruction::with2(
                Code::Sub_r64_rm64,
                iced_x86::Register::RAX,
                rip_q(ifoo_va),
            )?)?;
            a.jne(derived_base)?;
            a.mov(rax, qword_ptr(rdx + 8))?;
            a.add_instruction(Instruction::with2(
                Code::Sub_r64_rm64,
                iced_x86::Register::RAX,
                rip_q(ifoo_va + 8),
            )?)?;
            a.jne(derived_base)?;
            a.mov(qword_ptr(r8), rcx)?;
            a.xor(eax, eax)?;
            a.ret()?;
            a.set_label(&mut derived_base)?;
            a.jmp(qi)?;
            // A delegating IUnknown: each method loads the inner object's
            // vtable and jumps to the same slot of it.
            for (label, slot) in [
                (&mut fwd_qi, 0),
                (&mut fwd_add_ref, 8),
                (&mut fwd_release, 16),
            ] {
                a.set_label(label)?;
                a.mov(r9, qword_ptr(rcx + 0x10))?;
                a.mov(rax, qword_ptr(r9))?;
                a.mov(rcx, r9)?;
                a.mov(rax, qword_ptr(rax + slot))?;
                a.jmp(rax)?;
            }
            // A method of `(this, x)`: reads its second argument.
            a.set_label(&mut uses_rdx)?;
            a.mov(eax, edx)?;
            a.ret()?;
            // ole32's Release: the decrement by `or edx, -1; lock xadd`.
            a.set_label(&mut or_release)?;
            a.or(edx, -1)?;
            a.lock().xadd(dword_ptr(rcx + 8), edx)?;
            a.dec(edx)?;
            a.mov(eax, edx)?;
            a.ret()?;
            // The same shape with its constant made by `and edx, 0`.
            a.set_label(&mut and_release)?;
            a.and(edx, 0)?;
            a.lock().xadd(dword_ptr(rcx + 8), edx)?;
            a.mov(eax, edx)?;
            a.ret()?;
            // Methods of `(this, x, y)` and `(this, x, y, z)`.
            a.set_label(&mut uses_r8)?;
            a.mov(rax, r8)?;
            a.ret()?;
            a.set_label(&mut uses_r9)?;
            a.mov(rax, r9)?;
            a.ret()?;
            // An AddRef that calls out first, then reads what the call left
            // in `edx`.
            a.set_label(&mut after_call)?;
            a.sub(rsp, 0x28)?;
            a.call(method)?;
            a.mov(eax, edx)?;
            a.add(rsp, 0x28)?;
            a.ret()?;
            // Another interface's AddRef and Release: adjustor thunks.
            a.set_label(&mut add_ref_thunk)?;
            a.sub(rcx, 8)?;
            a.jmp(add_ref)?;
            a.set_label(&mut release_thunk)?;
            a.sub(rcx, 8)?;
            a.jmp(release)?;
            for label in [&mut add_ref, &mut release, &mut method] {
                a.set_label(label)?;
                a.mov(eax, 1)?;
                a.ret()?;
            }
            a.set_label(&mut end)?;
            a.nop()?;
            Ok(vec![
                tail,
                qi,
                thunk,
                half,
                in_code,
                stub,
                find,
                derived,
                fwd_qi,
                fwd_add_ref,
                fwd_release,
                uses_rdx,
                or_release,
                and_release,
                uses_r8,
                uses_r9,
                after_call,
                add_ref_thunk,
                release_thunk,
                add_ref,
                release,
                method,
                end,
            ])
        });
        let [
            tail,
            qi,
            thunk,
            half,
            in_code,
            stub,
            find,
            derived,
            fwd_qi,
            fwd_add_ref,
            fwd_release,
            uses_rdx,
            or_release,
            and_release,
            uses_r8,
            uses_r9,
            after_call,
            add_ref_thunk,
            release_thunk,
            add_ref,
            release,
            method,
            end,
        ] = l[..]
        else {
            unreachable!()
        };
        // Every label a function: .pdata for each.
        let starts = [
            tail,
            qi,
            thunk,
            half,
            in_code,
            stub,
            find,
            derived,
            fwd_qi,
            fwd_add_ref,
            fwd_release,
            uses_rdx,
            or_release,
            and_release,
            uses_r8,
            uses_r9,
            after_call,
            add_ref_thunk,
            release_thunk,
            add_ref,
            release,
            method,
            end,
        ];
        let functions: Vec<(u64, u64)> = starts.windows(2).map(|w| (w[0], w[1])).collect();
        let mut rdata = vec![0u8; 0x900];
        rdata[0x400..0x410].copy_from_slice(&IID_IUNKNOWN);
        rdata[0x420..0x430].copy_from_slice(&IFOO);
        let at = |k: usize| BASE + u64::from(RDATA_RVA) + 0x40 * k as u64 + 8;
        let layouts: [&[u64]; 13] = [
            &[qi, add_ref, release, method],
            &[thunk, add_ref, release],
            &[half, add_ref, release, method],
            &[in_code, add_ref, release, method],
            &[stub, add_ref, release, method],
            &[find, add_ref, release, method],
            &[derived, add_ref, release, method],
            &[tail, add_ref, release, method],
            &[derived, qi, add_ref, release, method],
            &[qi, uses_rdx, release, method],
            &[
                qi,
                add_ref,
                release,
                method,
                stub,
                add_ref_thunk,
                release_thunk,
                method,
            ],
            // Vtable 10 runs eight slots, to where 11 would start: 11 is
            // left empty so a zero word separates it from 12.
            &[],
            &[derived, fwd_qi, fwd_add_ref, fwd_release, method],
        ];
        for (k, slots) in layouts.iter().enumerate() {
            for (s, slot) in slots.iter().enumerate() {
                write64(&mut rdata, 0x40 * k + 8 + 8 * s, *slot);
            }
        }
        // Past the IIDs at 0x400..0x430: one vtable per clause of what slots
        // 1 and 2 may read.
        let clause_at = |k: usize| 0x500 + 0x40 * k + 8;
        let clauses: [[u64; 4]; 5] = [
            [qi, add_ref, or_release, method],
            [qi, uses_r8, release, method],
            [qi, add_ref, uses_r9, method],
            [qi, after_call, release, method],
            [qi, add_ref, and_release, method],
        ];
        for (k, slots) in clauses.iter().enumerate() {
            for (s, slot) in slots.iter().enumerate() {
                write64(&mut rdata, clause_at(k) + 8 * s, *slot);
            }
        }
        let clause_va = |k: usize| BASE + u64::from(RDATA_RVA) + clause_at(k) as u64;
        ComImage {
            file: image(code, rdata, None, &functions),
            full: at(0),
            adjusted: at(1),
            half: at(2),
            in_code: at(3),
            stub: at(4),
            find_connection_point: at(5),
            derived: at(6),
            derived_qi: derived,
            ifoo_va,
            tail: at(7),
            early: at(8),
            not_add_ref: at(9),
            two_interfaces: at(10),
            delegating: at(12),
            or_release: clause_va(0),
            reads_r8: clause_va(1),
            reads_r9: clause_va(2),
            after_call: clause_va(3),
            and_release: clause_va(4),
            qi,
            thunk,
            iid_va,
        }
    }

    /// The code-derived COM rule (fix round 1, review I-4): a run is a
    /// `ComVTable` when its slot 0 is a `QueryInterface` whose code compares
    /// both 8-byte halves of the requested IID against a constant outside
    /// the code — through an adjustor thunk too, which gives the subobject
    /// offset — and answers IID_IUnknown, itself or through the base
    /// `QueryInterface` it hands on to. Half a compare, a constant in
    /// `.text`, a stub (the blind fixture's `com_a` shape), or a method
    /// that compares a REFIID but never IID_IUnknown is not one, and such a
    /// run is the function slice it looks like.
    #[test]
    fn a_com_vtable_is_one_whose_query_interface_compares_the_iid() {
        let com = com_image();
        let pe = PeImage::load(&com.file).unwrap();
        let (tables, diagnostics) =
            pointer_tables::pointer_tables_with_diagnostics(&pe, None, &[]).unwrap();
        let shape = |va: u64| {
            tables
                .iter()
                .find(|t| t.va == va)
                .unwrap_or_else(|| panic!("no table at {va:#x}: {tables:#x?}"))
                .shape
                .clone()
        };
        let com_shape = |va: u64| match shape(va) {
            TableShape::ComVTable {
                query_interface,
                subobject_offset,
                iids,
                slots_bound: _,
            } => (
                query_interface,
                subobject_offset,
                iids.iter()
                    .map(|i| (i.va, i.iid, i.interface.as_deref().map(str::to_string)))
                    .collect::<Vec<_>>(),
            ),
            other => panic!("{va:#x}: {other:?}"),
        };
        // No symbols: every list is an upper bound.
        for table in &tables {
            if let TableShape::ComVTable { slots_bound, .. } = &table.shape {
                assert_eq!(*slots_bound, SlotsBound::UpperBound, "{:#x}", table.va);
            }
        }
        let iunknown = vec![(com.iid_va, IID_IUNKNOWN, Some("IUnknown".to_string()))];
        assert_eq!(com_shape(com.full), (com.qi, 0, iunknown.clone()));
        // Slot 0 is the thunk; `query_interface` is the body it reaches.
        let adjusted = tables.iter().find(|t| t.va == com.adjusted).unwrap();
        assert_eq!(adjusted.slots[0], com.thunk);
        assert_eq!(com_shape(com.adjusted), (com.qi, 8, iunknown));
        // A QueryInterface that answers IFoo and hands the rest (IUnknown
        // among them) on to its base's.
        assert_eq!(
            com_shape(com.derived),
            (com.derived_qi, 0, vec![(com.ifoo_va, IFOO, None)])
        );
        for (va, what) in [
            (com.half, "half an IID compared"),
            (com.in_code, "the IID constant in .text"),
            (com.stub, "a stub that returns a tag"),
            (
                com.find_connection_point,
                "an IID compared, but never IID_IUnknown: a FindConnectionPoint",
            ),
            (
                com.tail,
                "a framed tail call whose next function is a QueryInterface",
            ),
        ] {
            assert_eq!(
                shape(va),
                TableShape::FnSlice {
                    len: 4,
                    origin: None
                },
                "{what}"
            );
        }
        // N-2: the claim starts at the QueryInterface after the QI-shaped
        // last method of the vtable before it.
        assert!(
            !tables.iter().any(|t| t.va == com.early),
            "the previous vtable's last method is no vtable of its own"
        );
        assert_eq!(com_shape(com.early + 8).0, com.qi);
        // A QI-shaped method followed by a delegating IUnknown: no claim
        // starts on the method, and the run splits where the delegating
        // vtable begins.
        assert!(
            !tables.iter().any(|t| t.va == com.delegating),
            "the QI-shaped method before a delegating IUnknown starts nothing"
        );
        assert!(
            matches!(
                shape(com.delegating + 8),
                TableShape::FnSlice { len: 4, .. }
            ),
            "{:?}",
            shape(com.delegating + 8)
        );
        // Slot 1 reads a second argument: no AddRef, no COM vtable.
        assert!(
            matches!(shape(com.not_add_ref), TableShape::FnSlice { len: 4, .. }),
            "{:?}",
            shape(com.not_add_ref)
        );
        // N-3: the second interface of the same object ends the first.
        let first = tables.iter().find(|t| t.va == com.two_interfaces).unwrap();
        assert_eq!(first.slots.len(), 4, "{first:#x?}");
        assert_eq!(
            first.ended_by,
            TableEnd::NextTable {
                at: com.two_interfaces + 32
            }
        );
        assert!(
            matches!(
                shape(com.two_interfaces + 32),
                TableShape::FnSlice { len: 4, .. }
            ),
            "{:?}",
            shape(com.two_interfaces + 32)
        );
        // What slots 1 and 2 may read (re-review 2, O1–O3): `or r, -1` is a
        // write, `r8` and `r9` are arguments, and a `call` clobbers all
        // three argument registers.
        for (va, what) in [
            (com.or_release, "`or edx, -1` writes edx: a Release"),
            (com.and_release, "`and edx, 0` writes edx: a Release"),
            (com.after_call, "edx read after a call is the callee's"),
        ] {
            assert_eq!(com_shape(va).0, com.qi, "{what}");
        }
        for (va, what) in [
            (com.reads_r8, "slot 1 reads r8, a third argument"),
            (com.reads_r9, "slot 2 reads r9, a fourth argument"),
        ] {
            assert!(
                matches!(shape(va), TableShape::FnSlice { len: 4, .. }),
                "{what}: {:?}",
                shape(va)
            );
        }
        let summary = diagnostics.by_code("PE0064")[0].to_string();
        assert!(summary.contains("8 COM vtable(s)"), "{summary}");
        assert!(
            summary.contains("1 of those at the next interface of the same object"),
            "{summary}"
        );
    }

    /// Removing the no-result guard must make this fail: a QI-shaped last
    /// method followed by pointer/void methods is not an IUnknown triple.
    /// Both alleged ULONG(this) slots must reject a decoded void return,
    /// without restricting valid ULONG results to writes through EAX.
    #[test]
    fn a_void_method_cannot_supply_an_iunknown_reference_count() {
        let iid_va = BASE + u64::from(RDATA_RVA) + 0x400;
        let (code, labels) = assemble(|a| {
            let mut qi = a.create_label();
            let mut no = a.create_label();
            let mut no_result = a.create_label();
            let mut pointer_result = a.create_label();
            let mut eax_result = a.create_label();
            let mut rax_result = a.create_label();
            let mut call_result = a.create_label();
            let mut tail_result = a.create_label();
            let mut end = a.create_label();
            a.set_label(&mut qi)?;
            for offset in [0, 8] {
                a.mov(rax, qword_ptr(rdx + offset))?;
                a.add_instruction(Instruction::with2(
                    Code::Cmp_r64_rm64,
                    iced_x86::Register::RAX,
                    MemoryOperand::with_base_displ_size(
                        iced_x86::Register::RIP,
                        (iid_va + offset as u64) as i64,
                        8,
                    ),
                )?)?;
                a.jne(no)?;
            }
            a.mov(qword_ptr(r8), rcx)?;
            a.xor(eax, eax)?;
            a.ret()?;
            a.set_label(&mut no)?;
            a.mov(eax, 0x8000_4002u32)?;
            a.ret()?;
            a.set_label(&mut no_result)?;
            a.ret()?;
            a.set_label(&mut pointer_result)?;
            lea_rip(a, iced_x86::Register::RAX, iid_va)?;
            a.ret()?;
            a.set_label(&mut eax_result)?;
            a.mov(eax, 1)?;
            a.ret()?;
            a.set_label(&mut rax_result)?;
            // The low 32 bits are a valid ULONG even with an RAX write.
            a.mov(rax, 0x1_0000_0001u64)?;
            a.ret()?;
            a.set_label(&mut call_result)?;
            a.sub(rsp, 0x28)?;
            a.call(eax_result)?;
            a.add(rsp, 0x28)?;
            a.ret()?;
            a.set_label(&mut tail_result)?;
            a.sub(rcx, 8)?;
            a.jmp(eax_result)?;
            a.set_label(&mut end)?;
            a.nop()?;
            Ok(vec![
                qi,
                no_result,
                pointer_result,
                eax_result,
                rax_result,
                call_result,
                tail_result,
                end,
            ])
        });
        let [
            qi,
            no_result,
            pointer_result,
            eax_result,
            rax_result,
            call_result,
            tail_result,
            _,
        ] = labels[..]
        else {
            unreachable!()
        };
        let functions: Vec<_> = labels.windows(2).map(|w| (w[0], w[1])).collect();
        let layouts = [
            [qi, pointer_result, no_result, eax_result],
            [qi, no_result, eax_result, eax_result],
            [qi, eax_result, no_result, eax_result],
            [qi, rax_result, eax_result, eax_result],
            [qi, call_result, eax_result, eax_result],
            [qi, tail_result, eax_result, eax_result],
        ];
        let mut rdata = vec![0u8; 0x900];
        rdata[0x400..0x410].copy_from_slice(&IID_IUNKNOWN);
        for (k, slots) in layouts.iter().enumerate() {
            for (index, slot) in slots.iter().enumerate() {
                write64(&mut rdata, 0x40 * k + 8 * index, *slot);
            }
        }
        let pe = PeImage::load(&image(code, rdata, None, &functions)).unwrap();
        for (door, tables) in every_door(&pe) {
            for k in 0..layouts.len() {
                let va = BASE + u64::from(RDATA_RVA) + 0x40 * k as u64;
                let table = tables.iter().find(|t| t.va == va).unwrap();
                if k < 3 {
                    assert!(
                        matches!(table.shape, TableShape::FnSlice { len: 4, .. }),
                        "{door}: void method in case {k}: {:?}",
                        table.shape
                    );
                } else {
                    assert!(
                        matches!(table.shape, TableShape::ComVTable { .. }),
                        "{door}: valid count result in case {k}: {:?}",
                        table.shape
                    );
                }
            }
        }
    }

    /// Stopping at the first padding byte loses the reachable IUnknown
    /// block; skipping padding blindly accepts the unreachable control.
    #[test]
    fn only_a_reachable_iunknown_compare_after_padding_can_establish_com() {
        for reachable in [true, false] {
            let iid_va = BASE + u64::from(RDATA_RVA) + 0x400;
            let ifoo_va = iid_va + 0x20;
            let (code, labels) = assemble(|a| {
                let mut entry = a.create_label();
                let mut no = a.create_label();
                let mut unknown = a.create_label();
                let mut unknown_no = a.create_label();
                let mut count = a.create_label();
                let mut end = a.create_label();
                a.set_label(&mut entry)?;
                for offset in [0, 8] {
                    a.mov(rax, qword_ptr(rdx + offset))?;
                    a.add_instruction(Instruction::with2(
                        Code::Cmp_r64_rm64,
                        iced_x86::Register::RAX,
                        MemoryOperand::with_base_displ_size(
                            iced_x86::Register::RIP,
                            (ifoo_va + offset as u64) as i64,
                            8,
                        ),
                    )?)?;
                    a.jne(if reachable { unknown } else { no })?;
                }
                a.xor(eax, eax)?;
                a.ret()?;
                a.set_label(&mut no)?;
                a.mov(eax, 0x8000_4002u32)?;
                a.ret()?;
                a.int3()?;
                a.set_label(&mut unknown)?;
                for offset in [0, 8] {
                    a.mov(rax, qword_ptr(rdx + offset))?;
                    a.add_instruction(Instruction::with2(
                        Code::Cmp_r64_rm64,
                        iced_x86::Register::RAX,
                        MemoryOperand::with_base_displ_size(
                            iced_x86::Register::RIP,
                            (iid_va + offset as u64) as i64,
                            8,
                        ),
                    )?)?;
                    a.jne(unknown_no)?;
                }
                a.xor(eax, eax)?;
                a.ret()?;
                a.set_label(&mut unknown_no)?;
                a.mov(eax, 0x8000_4002u32)?;
                a.ret()?;
                a.set_label(&mut count)?;
                a.mov(eax, 1)?;
                a.ret()?;
                a.set_label(&mut end)?;
                a.nop()?;
                Ok(vec![entry, count, end])
            });
            let [entry, count, end] = labels[..] else {
                unreachable!()
            };
            let mut rdata = vec![0u8; 0x900];
            rdata[0x400..0x410].copy_from_slice(&IID_IUNKNOWN);
            rdata[0x420..0x430].copy_from_slice(&IFOO);
            for (k, slot) in [entry, count, count, count].iter().enumerate() {
                write64(&mut rdata, 8 * k, *slot);
            }
            // Padding and the cold compare are inside the SAME measured
            // function extent. Only a direct edge makes that block code
            // this QueryInterface can execute.
            let pe =
                PeImage::load(&image(code, rdata, None, &[(entry, count), (count, end)])).unwrap();
            for (door, tables) in every_door(&pe) {
                let table = tables
                    .iter()
                    .find(|t| t.va == BASE + u64::from(RDATA_RVA))
                    .unwrap();
                assert_eq!(
                    matches!(table.shape, TableShape::ComVTable { .. }),
                    reachable,
                    "{door}: IUnknown block reachable={reachable}: {:?}",
                    table.shape
                );
            }
        }
    }

    /// The null-output fallthrough visits the shared compares first with
    /// dummy values; a later edge carries actual IID halves to that join.
    #[test]
    fn a_qi_join_revisits_when_incoming_iid_evidence_changes() {
        for loads_iid in [true, false] {
            let iid_va = BASE + u64::from(RDATA_RVA) + 0x400;
            let (code, labels) = assemble(|a| {
                let mut entry = a.create_label();
                let mut valid = a.create_label();
                let mut join = a.create_label();
                let mut no = a.create_label();
                let mut count = a.create_label();
                let mut end = a.create_label();
                a.set_label(&mut entry)?;
                a.test(r8, r8)?;
                a.jne(valid)?;
                a.xor(eax, eax)?;
                a.xor(r9d, r9d)?;
                a.jmp(join)?;
                a.set_label(&mut valid)?;
                if loads_iid {
                    a.mov(rax, qword_ptr(rdx))?;
                    a.mov(r9, qword_ptr(rdx + 8))?;
                } else {
                    a.xor(eax, eax)?;
                    a.xor(r9d, r9d)?;
                }
                a.set_label(&mut join)?;
                for (register, offset) in
                    [(iced_x86::Register::RAX, 0u64), (iced_x86::Register::R9, 8)]
                {
                    a.add_instruction(Instruction::with2(
                        Code::Cmp_r64_rm64,
                        register,
                        MemoryOperand::with_base_displ_size(
                            iced_x86::Register::RIP,
                            (iid_va + offset) as i64,
                            8,
                        ),
                    )?)?;
                    a.jne(no)?;
                }
                a.mov(qword_ptr(r8), rcx)?;
                a.xor(eax, eax)?;
                a.ret()?;
                a.set_label(&mut no)?;
                a.mov(eax, 0x8000_4002u32)?;
                a.ret()?;
                a.set_label(&mut count)?;
                a.mov(eax, 1)?;
                a.ret()?;
                a.set_label(&mut end)?;
                a.nop()?;
                Ok(vec![entry, count, end])
            });
            let [entry, count, end] = labels[..] else {
                unreachable!()
            };
            let mut rdata = vec![0u8; 0x900];
            rdata[0x400..0x410].copy_from_slice(&IID_IUNKNOWN);
            for (index, slot) in [entry, count, count, count].iter().enumerate() {
                write64(&mut rdata, 8 * index, *slot);
            }
            let pe =
                PeImage::load(&image(code, rdata, None, &[(entry, count), (count, end)])).unwrap();
            for (door, tables) in every_door(&pe) {
                let table = tables
                    .iter()
                    .find(|table| table.va == BASE + u64::from(RDATA_RVA))
                    .unwrap();
                assert_eq!(
                    matches!(table.shape, TableShape::ComVTable { .. }),
                    loads_iid,
                    "{door}: join with real IID evidence={loads_iid}: {:?}",
                    table.shape
                );
            }
        }
    }

    /// Given symbols (a PDB), a run ends where a symbol begins another
    /// object, and a COM vtable's slot list is its own: `SlotsBound::Symbols`
    /// (fix round 2, review N-3).
    #[test]
    fn a_symbol_ends_a_com_vtable_s_slots() {
        let com = com_image();
        let pe = PeImage::load(&com.file).unwrap();
        let symbols: std::collections::HashMap<u64, String> =
            [(com.full + 24, "??_7Next@@6B@".to_string())].into();
        let (tables, diagnostics) =
            pointer_tables::pointer_tables_with_symbols(&pe, None, &[], &symbols).unwrap();
        let full = tables.iter().find(|t| t.va == com.full).unwrap();
        assert_eq!(full.slots.len(), 3, "{full:#x?}");
        assert_eq!(full.ended_by, TableEnd::Symbol { at: com.full + 24 });
        assert!(
            matches!(
                full.shape,
                TableShape::ComVTable {
                    slots_bound: SlotsBound::Symbols,
                    ..
                }
            ),
            "{:?}",
            full.shape
        );
        assert!(
            diagnostics.by_code("PE0064")[0]
                .to_string()
                .contains("1 at a symbol"),
            "{diagnostics}"
        );
        // Without them: the four slots, an upper bound.
        let bare = pointer_tables::pointer_tables(&pe, None, &[]).unwrap();
        let full = bare.iter().find(|t| t.va == com.full).unwrap();
        assert_eq!(full.slots.len(), 4);
    }

    /// An x64 `switch` of four arms whose guard `guard` writes (labels
    /// `[entry, jump, end, arm_0..arm_3]`), dispatched through an RVA table.
    fn guarded_switch(
        guard: impl FnOnce(&mut CodeAssembler, CodeLabel, CodeLabel) -> Result<(), IcedError>,
    ) -> (Vec<u8>, Vec<u64>) {
        assemble(|a| {
            let mut entry = a.create_label();
            let mut jump = a.create_label();
            let mut end = a.create_label();
            let mut block = a.create_label();
            let mut default = a.create_label();
            let mut arms: Vec<CodeLabel> = (0..4).map(|_| a.create_label()).collect();
            a.set_label(&mut entry)?;
            guard(a, default, block)?;
            a.set_label(&mut block)?;
            lea_rip(a, iced_x86::Register::RDX, BASE)?;
            a.mov(eax, dword_ptr(rdx + rcx * 4 + TABLE as i32))?;
            a.add(rax, rdx)?;
            a.set_label(&mut jump)?;
            a.jmp(rax)?;
            for (i, arm) in arms.iter_mut().enumerate() {
                a.set_label(arm)?;
                a.mov(eax, 0x5000 + i as u32)?;
                a.ret()?;
            }
            a.set_label(&mut default)?;
            a.mov(eax, 0xDEFAu32)?;
            a.ret()?;
            a.set_label(&mut end)?;
            a.nop()?;
            let mut labels = vec![entry, jump, end];
            labels.extend(arms);
            Ok(labels)
        })
    }

    /// The table of `guarded_switch`, a fifth word after it that is a valid
    /// target too (so a bound one too high reads it and is not refused),
    /// executed by the engine for every index: the bound is the compare's
    /// condition, not its immediate.
    fn bound_is(code: Vec<u8>, l: &[u64], what: &str) {
        let mut targets = l[3..7].to_vec();
        targets.push(l[3]);
        let file = image(code, rva_table(&targets), None, &[(l[0], l[2])]);
        let pe = PeImage::load(&file).unwrap();
        let tables = pointer_tables::pointer_tables(&pe, None, &[]).unwrap();
        let table = only_jump_table(&tables);
        assert_eq!(
            (only_site(table).index.bound, table.slots.len()),
            (3, 4),
            "{what}: indices 0..=3 reach the table"
        );
        for i in 0..7u32 {
            let expected = (i <= 3).then(|| table.slots[i as usize]);
            assert_eq!(run(&file, l[0], i, l[1]), expected, "{what}: index {i}");
        }
    }

    /// J1 (review I-7): `cmp ecx, 4; jae default` lets 0..=3 through — JAE
    /// jumps when CF = 0 (SDM Vol. 2, Jcc), so the bound is one below the
    /// immediate.
    #[test]
    fn a_jae_guard_bounds_one_below_its_immediate() {
        let (code, l) = guarded_switch(|a, default, _| {
            a.cmp(ecx, 4)?;
            a.jae(default)?;
            a.mov(ecx, ecx)
        });
        bound_is(code, &l, "cmp 4; jae");
    }

    /// J2 (review I-7): `cmp ecx, 4; jb block` — the bound on the branch
    /// *to* the table's block: JB jumps when CF = 1, so the index is below
    /// 4.
    #[test]
    fn a_jb_to_the_table_s_block_bounds_one_below_its_immediate() {
        let (code, l) = guarded_switch(|a, default, block| {
            a.cmp(ecx, 4)?;
            a.jb(block)?;
            a.jmp(default)
        });
        bound_is(code, &l, "cmp 4; jb block");
    }

    /// J6 (review I-7): an index sign-extended before its guard (`movsxd`)
    /// can be negative, and the rule says so.
    #[test]
    fn a_sign_extended_index_is_signed() {
        let (code, l) = assemble(|a| {
            let mut entry = a.create_label();
            let mut jump = a.create_label();
            let mut end = a.create_label();
            let mut default = a.create_label();
            let mut arms: Vec<CodeLabel> = (0..4).map(|_| a.create_label()).collect();
            a.set_label(&mut entry)?;
            a.movsxd(rax, ecx)?;
            a.cmp(rax, 3)?;
            a.ja(default)?;
            lea_rip(a, iced_x86::Register::RDX, BASE)?;
            a.mov(eax, dword_ptr(rdx + rax * 4 + TABLE as i32))?;
            a.add(rax, rdx)?;
            a.set_label(&mut jump)?;
            a.jmp(rax)?;
            for (i, arm) in arms.iter_mut().enumerate() {
                a.set_label(arm)?;
                a.mov(eax, 0x5000 + i as u32)?;
                a.ret()?;
            }
            a.set_label(&mut default)?;
            a.mov(eax, 0xDEFAu32)?;
            a.ret()?;
            a.set_label(&mut end)?;
            a.nop()?;
            let mut labels = vec![entry, jump, end];
            labels.extend(arms);
            Ok(labels)
        });
        let file = image(code, rva_table(&l[3..7]), None, &[(l[0], l[2])]);
        let pe = PeImage::load(&file).unwrap();
        let tables = pointer_tables::pointer_tables(&pe, None, &[]).unwrap();
        let index = &only_site(only_jump_table(&tables)).index;
        assert_eq!(
            (
                index.signed,
                index.bias,
                index.bound,
                index.index_register.as_str()
            ),
            (true, 0, 3, "ecx"),
            "movsxd: the index is signed"
        );
        // -1 sign-extends above the bound: the default arm.
        assert_eq!(run(&file, l[0], u32::MAX, l[1]), None);
        assert_eq!(run(&file, l[0], 2, l[1]), Some(l[5]));
    }

    /// J11 (review I-7): `r10` and `r11` are volatile in the Microsoft x64
    /// convention, so a base set in one before a call is not known after
    /// it: read on the MSVC idiom's hypothesis, and flagged — unlike `r15`
    /// in `a_callee_saved_base_set_once_is_read_not_inferred`.
    #[test]
    fn a_volatile_base_across_a_call_is_inferred() {
        for base in [iced_x86::Register::R10, iced_x86::Register::R11] {
            let (code, l) = assemble(|a| {
                let mut entry = a.create_label();
                let mut jump = a.create_label();
                let mut end = a.create_label();
                let mut helper = a.create_label();
                let mut default = a.create_label();
                let mut arms: Vec<CodeLabel> = (0..4).map(|_| a.create_label()).collect();
                let reg = if base == iced_x86::Register::R10 {
                    r10
                } else {
                    r11
                };
                a.set_label(&mut entry)?;
                lea_rip(a, base, BASE)?;
                a.call(helper)?;
                a.cmp(ecx, 3)?;
                a.ja(default)?;
                a.mov(eax, ecx)?;
                a.mov(ecx, dword_ptr(reg + rax * 4 + TABLE as i32))?;
                a.add(rcx, reg)?;
                a.set_label(&mut jump)?;
                a.jmp(rcx)?;
                for (i, arm) in arms.iter_mut().enumerate() {
                    a.set_label(arm)?;
                    a.mov(eax, 0x5000 + i as u32)?;
                    a.ret()?;
                }
                a.set_label(&mut default)?;
                a.mov(eax, 0xDEFAu32)?;
                a.ret()?;
                a.set_label(&mut helper)?;
                a.ret()?;
                a.set_label(&mut end)?;
                a.nop()?;
                let mut labels = vec![entry, jump, end];
                labels.extend(arms);
                Ok(labels)
            });
            let file = image(code, rva_table(&l[3..7]), None, &[(l[0], l[2])]);
            let pe = PeImage::load(&file).unwrap();
            let tables = pointer_tables::pointer_tables(&pe, None, &[]).unwrap();
            let table = only_jump_table(&tables);
            assert!(
                only_site(table).base_inferred,
                "{base:?} is volatile: a call between its write and the dispatch leaves it unknown"
            );
            assert_eq!(table.slots, l[3..7]);
        }
    }

    /// J7 (review I-7): a `RUNTIME_FUNCTION` whose `UnwindData` has bit 0
    /// set (`RUNTIME_FUNCTION_INDIRECT`) names another entry — its cold
    /// fragment belongs to that function, and a table whose arms lie there
    /// is the function's.
    #[test]
    fn an_indirect_runtime_function_is_a_fragment_of_the_entry_it_names() {
        let (code, l) = assemble(|a| {
            let mut entry = a.create_label();
            let mut jump = a.create_label();
            let mut end = a.create_label();
            let mut default = a.create_label();
            let mut arms: Vec<CodeLabel> = (0..4).map(|_| a.create_label()).collect();
            a.set_label(&mut entry)?;
            a.cmp(ecx, 3)?;
            a.ja(default)?;
            a.mov(ecx, ecx)?;
            lea_rip(a, iced_x86::Register::RDX, BASE)?;
            a.mov(eax, dword_ptr(rdx + rcx * 4 + TABLE as i32))?;
            a.add(rax, rdx)?;
            a.set_label(&mut jump)?;
            a.jmp(rax)?;
            for arm in arms.iter_mut().take(2) {
                a.set_label(arm)?;
                a.mov(eax, 0x5000)?;
                a.ret()?;
            }
            a.set_label(&mut default)?;
            a.mov(eax, 0xDEFAu32)?;
            a.ret()?;
            // The cold fragment: two arms (it starts at arm 2's label).
            for arm in arms.iter_mut().skip(2) {
                a.set_label(arm)?;
                a.mov(eax, 0x6000)?;
                a.ret()?;
            }
            a.set_label(&mut end)?;
            a.nop()?;
            let mut labels = vec![entry, jump, end];
            labels.extend(arms);
            Ok(labels)
        });
        // [entry, jump, end, arm_0..arm_3]; the fragment starts at arm 2.
        let cold = l[5];
        let mut rdata = rva_table(&l[3..7]);
        rdata.resize(0x900, 0);
        rdata[(UNWIND - RDATA_RVA) as usize] = 1;
        // Entry 0 is the primary at PDATA_RVA; entry 1's UnwindData is that
        // entry's RVA with bit 0 set.
        let entries = [
            (rva(l[0]), rva(cold), UNWIND),
            (rva(cold), rva(l[2]), PDATA_RVA | 1),
        ];
        let file = pe_fixture::Fixture::x64()
            .section(Section::text(code))
            .section(Section::rdata(rdata))
            .exception_directory(PDATA_RVA, &build_exception_blob(&entries))
            .build();
        let pe = PeImage::load(&file).unwrap();
        let (tables, diagnostics) =
            pointer_tables::pointer_tables_with_diagnostics(&pe, None, &[]).unwrap();
        let table = tables
            .iter()
            .find(|t| matches!(t.shape, TableShape::JumpTable { .. }))
            .unwrap_or_else(|| panic!("the table is refused:\n{diagnostics}"));
        assert_eq!(table.slots, l[3..7]);
        assert_eq!(
            only_site(table).function,
            FunctionExtent::Pdata {
                ranges: vec![(l[0], cold), (cold, l[2])].into()
            },
            "the primary, then the fragment its indirect entry names"
        );
    }

    /// J5 (review I-7): the TLS directory's `AddressOfCallBacks` is at +24
    /// in PE32+ (PE/COFF §6.7.1): the array it names is a function slice
    /// whose origin says so, and its functions are entries.
    #[test]
    fn the_tls_callback_array_is_named_by_its_directory_field() {
        let (code, l) = assemble(|a| {
            let mut first = a.create_label();
            let mut second = a.create_label();
            let mut end = a.create_label();
            a.set_label(&mut first)?;
            a.mov(eax, 1)?;
            a.ret()?;
            a.set_label(&mut second)?;
            a.mov(eax, 2)?;
            a.ret()?;
            a.set_label(&mut end)?;
            a.nop()?;
            Ok(vec![first, second, end])
        });
        let mut rdata = vec![0u8; 0x900];
        // IMAGE_TLS_DIRECTORY64 at +0x200: raw data start/end, index,
        // callbacks, zero fill, characteristics.
        let callbacks = BASE + u64::from(RDATA_RVA) + 0x300;
        let index_slot = BASE + u64::from(RDATA_RVA) + 0x280;
        write64(&mut rdata, 0x200 + 16, index_slot);
        write64(&mut rdata, 0x200 + 24, callbacks);
        write64(&mut rdata, 0x300, l[0]);
        write64(&mut rdata, 0x308, l[1]);
        // The index slot holds two code pointers too, so reading the wrong
        // field would still find a "callback array" — at the wrong place.
        write64(&mut rdata, 0x280, l[1]);
        write64(&mut rdata, 0x288, l[0]);
        let file = {
            let mut rdata = rdata;
            rdata[(UNWIND - RDATA_RVA) as usize] = 1;
            let entries = [
                (rva(l[0]), rva(l[1]), UNWIND),
                (rva(l[1]), rva(l[2]), UNWIND),
            ];
            pe_fixture::Fixture::x64()
                .section(Section::text(code))
                .section(Section::rdata(rdata))
                .exception_directory(PDATA_RVA, &build_exception_blob(&entries))
                .directory(9, RDATA_RVA + 0x200, 40)
                .build()
        };
        let pe = PeImage::load(&file).unwrap();
        let tables = pointer_tables::pointer_tables(&pe, None, &[]).unwrap();
        let at = |va: u64| tables.iter().find(|t| t.va == va);
        assert_eq!(
            at(callbacks).map(|t| (&t.shape, &t.slots)),
            Some((
                &TableShape::FnSlice {
                    len: 2,
                    origin: Some("tls-callbacks".into())
                },
                &vec![l[0], l[1]]
            )),
            "{tables:#x?}"
        );
        assert!(
            at(index_slot).is_none_or(|t| !matches!(
                &t.shape,
                TableShape::FnSlice {
                    origin: Some(_),
                    ..
                }
            )),
            "the AddressOfIndex slot is not the callback array"
        );
    }

    /// An x86 switch `cmp ecx, 3; ja; jmp [ecx*4+T]` over an `Absolute32`
    /// table, with the index biased by `lea eax, [ecx-5]` when `biased`.
    /// Labels: `[entry, jump, end, arm_0..arm_3]`; the table is at
    /// `table_va` in `.rdata`.
    fn x86_switch(table_va: u32, biased: bool) -> (Vec<u8>, Vec<u64>) {
        use pe_fixture::PREFERRED_BASE_32;
        let mut a = CodeAssembler::new(32).unwrap();
        let mut entry = a.create_label();
        let mut jump = a.create_label();
        let mut end = a.create_label();
        let mut default = a.create_label();
        let mut arms: Vec<CodeLabel> = (0..4).map(|_| a.create_label()).collect();
        a.set_label(&mut entry).unwrap();
        let index = if biased {
            a.lea(eax, ecx - 5).unwrap();
            eax
        } else {
            ecx
        };
        a.cmp(index, 3).unwrap();
        a.ja(default).unwrap();
        a.set_label(&mut jump).unwrap();
        a.jmp(dword_ptr(index * 4 + table_va)).unwrap();
        for (i, arm) in arms.iter_mut().enumerate() {
            a.set_label(arm).unwrap();
            a.mov(eax, 0x5000 + i as u32).unwrap();
            a.ret().unwrap();
        }
        a.set_label(&mut default).unwrap();
        a.mov(eax, 0xDEFAu32).unwrap();
        a.ret().unwrap();
        a.set_label(&mut end).unwrap();
        a.nop().unwrap();
        let r = a
            .assemble_options(
                PREFERRED_BASE_32 + u64::from(TEXT_RVA),
                BlockEncoderOptions::RETURN_NEW_INSTRUCTION_OFFSETS,
            )
            .unwrap();
        let mut labels = vec![entry, jump, end];
        labels.extend(arms);
        let labels = labels.iter().map(|l| r.label_ip(l).unwrap()).collect();
        (r.inner.code_buffer, labels)
    }

    fn x86_image(code: Vec<u8>, table_rva: u32, targets: &[u64]) -> Vec<u8> {
        let mut rdata = vec![0u8; 0x100];
        for (i, t) in targets.iter().enumerate() {
            write32(
                &mut rdata,
                (table_rva - RDATA_RVA) as usize + 4 * i,
                *t as u32,
            );
        }
        pe_fixture::Fixture::x86()
            .section(Section::text(code))
            .section(Section::rdata(rdata))
            .build()
    }

    fn caller_range(begin: u64, end: u64, base: u64) -> PeRuntimeFunction {
        PeRuntimeFunction::from_bytes(
            &[
                ((begin - base) as u32).to_le_bytes(),
                ((end - base) as u32).to_le_bytes(),
                0u32.to_le_bytes(),
            ]
            .concat()
            .try_into()
            .unwrap(),
        )
    }

    /// J3 (review I-7): an x86 image mapped away from its preferred base.
    /// MSVC x86 lays the table right after the function, in `.text`; its
    /// `Absolute32` entries and the dispatch's displacement are VAs, and
    /// with the `HIGHLOW` fixups a linker writes (PE/COFF §6.6) the loader
    /// moves them: the table is read, and held to the function, where the
    /// image is. (The reader's own rebase of a preferred-base word is the
    /// identity for every image `PeImage` maps: it refuses a moved image
    /// whose relocation directory walks to no block — see the report.)
    #[test]
    fn an_x86_table_read_away_from_the_preferred_base_is_where_the_image_is() {
        use pe_fixture::{IMAGE_REL_BASED_HIGHLOW, PREFERRED_BASE_32};
        let (probe, _) = x86_switch(0x1000_1000, false);
        let table_rva = (TEXT_RVA + probe.len() as u32).next_multiple_of(4);
        let table_va = PREFERRED_BASE_32 + u64::from(table_rva);
        let (mut code, l) = x86_switch(table_va as u32, false);
        code.resize((table_rva - TEXT_RVA) as usize, 0xCC);
        for target in &l[3..7] {
            code.extend_from_slice(&(*target as u32).to_le_bytes());
        }
        let end = PREFERRED_BASE_32 + u64::from(TEXT_RVA) + code.len() as u64;
        // `jmp [index*4+disp32]`: FF 24 85 disp32, the displacement at +3.
        let displacement = (l[1] - PREFERRED_BASE_32) as u32 + 3;
        let mut fixups = vec![(IMAGE_REL_BASED_HIGHLOW, (displacement - TEXT_RVA) as u16)];
        for i in 0..4u32 {
            fixups.push((
                IMAGE_REL_BASED_HIGHLOW,
                (table_rva + 4 * i - TEXT_RVA) as u16,
            ));
        }
        let moved = PREFERRED_BASE_32 + 0x0100_0000;
        let delta = moved - PREFERRED_BASE_32;
        let file = pe_fixture::Fixture::x86()
            .section(Section::text(code))
            .reloc_block(TEXT_RVA, &fixups)
            .build();
        let pe = PeImage::load_at(&file, moved).unwrap();
        let range = caller_range(l[0] + delta, end + delta, moved);
        let (tables, diagnostics) =
            pointer_tables::jump_tables_in_with_diagnostics(&pe, &range).unwrap();
        assert_eq!(tables.len(), 1, "{diagnostics}");
        assert_eq!(tables[0].va, table_va + delta);
        assert_eq!(
            tables[0].slots,
            l[3..7].iter().map(|t| t + delta).collect::<Vec<_>>(),
            "the entries, where the image is"
        );
    }

    /// J4 (review I-7): in 32-bit code a displacement is a signed value
    /// added modulo the address size (SDM Vol. 1 §3.7.5): `lea eax,
    /// [ecx-5]` biases the index by 5, not by 0xFFFFFFFB.
    #[test]
    fn an_x86_lea_bias_is_a_signed_displacement() {
        use pe_fixture::PREFERRED_BASE_32;
        let table_rva = RDATA_RVA + 0x10;
        let table_va = (PREFERRED_BASE_32 + u64::from(table_rva)) as u32;
        let (code, l) = x86_switch(table_va, true);
        let file = x86_image(code, table_rva, &l[3..7]);
        let pe = PeImage::load(&file).unwrap();
        let range = caller_range(l[0], l[2], PREFERRED_BASE_32);
        let tables = pointer_tables::jump_tables_in(&pe, &range).unwrap();
        assert_eq!(tables.len(), 1);
        let index = &only_site(&tables[0]).index;
        assert_eq!(
            (index.bias, index.bound, index.index_register.as_str()),
            (5, 3, "ecx"),
            "cases 5..=8 reach the table"
        );
        assert_eq!(tables[0].slots, l[3..7]);
    }

    /// Review I-3: a table of case labels in an x64 leaf (no
    /// `RUNTIME_FUNCTION`) whose dispatch has no bound in the code is not
    /// decoded (`PE0061`), and the data scan that then reads it does not
    /// call it a `FnSlice`: code no evidence names a function entry is
    /// `Unknown`. Leaf code can hold a jump table — every `sw_*` of
    /// switches.dll x64 /O2 is a leaf with one.
    #[test]
    fn a_leaf_s_case_labels_are_unknown_not_a_function_slice() {
        let (code, l) = assemble(|a| {
            let mut framed = a.create_label();
            let mut framed_end = a.create_label();
            let mut leaf = a.create_label();
            let mut arms: Vec<CodeLabel> = (0..8).map(|_| a.create_label()).collect();
            a.set_label(&mut framed)?;
            a.sub(rsp, 0x28)?;
            a.add(rsp, 0x28)?;
            a.ret()?;
            a.set_label(&mut framed_end)?;
            a.int3()?;
            a.set_label(&mut leaf)?;
            lea_rip(a, iced_x86::Register::RDX, BASE + u64::from(TABLE))?;
            a.jmp(qword_ptr(rdx + rcx * 8))?;
            for (i, arm) in arms.iter_mut().enumerate() {
                a.set_label(arm)?;
                a.mov(eax, 0x100 + i as u32)?;
                a.ret()?;
            }
            let mut labels = vec![framed, framed_end];
            labels.extend(arms);
            Ok(labels)
        });
        let mut rdata = vec![0u8; 0x900];
        for (i, va) in l[2..].iter().enumerate() {
            write64(&mut rdata, (TABLE - RDATA_RVA) as usize + 8 * i, *va);
        }
        let file = image(code, rdata, None, &[(l[0], l[1])]);
        let pe = PeImage::load(&file).unwrap();
        let (tables, diagnostics) =
            pointer_tables::pointer_tables_with_diagnostics(&pe, None, &[]).unwrap();
        assert_eq!(diagnostics.by_code("PE0061").len(), 1, "{diagnostics}");
        let table = tables
            .iter()
            .find(|t| t.va == BASE + u64::from(TABLE))
            .expect("the data scan reads the run");
        assert_eq!(
            table.shape,
            TableShape::Unknown {
                code_slots: 8,
                entry_slots: 0
            },
            "eight labels inside one leaf are not function entries"
        );
    }

    /// Review I-6: a Rust-shaped header whose size is not a multiple of its
    /// align (`[code, 12, 8, code, code]`) is no Rust type's — the Rust
    /// Reference, "Type layout" — and is refused by name.
    #[test]
    fn a_rust_header_with_size_not_a_multiple_of_align_is_refused() {
        let (code, l) = assemble(|a| {
            let mut f: Vec<CodeLabel> = (0..4).map(|_| a.create_label()).collect();
            for label in f.iter_mut().take(3) {
                a.set_label(label)?;
                a.sub(rsp, 0x28)?;
                a.add(rsp, 0x28)?;
                a.ret()?;
            }
            a.set_label(&mut f[3])?;
            a.nop()?;
            Ok(f)
        });
        let mut rdata = vec![0u8; 0x900];
        let at = (TABLE - RDATA_RVA) as usize;
        write64(&mut rdata, at, l[0]);
        write64(&mut rdata, at + 8, 12);
        write64(&mut rdata, at + 16, 8);
        write64(&mut rdata, at + 24, l[1]);
        write64(&mut rdata, at + 32, l[2]);
        let functions = [(l[0], l[1]), (l[1], l[2]), (l[2], l[3])];
        let file = image(code, rdata, None, &functions);
        let pe = PeImage::load(&file).unwrap();
        let info = rtti::recover_types(&pe, None).unwrap();
        assert!(
            info.vtables.is_empty(),
            "size 12 with align 8 is no Rust type's: {:#x?}",
            info.vtables
        );
        assert!(
            info.diagnostics
                .by_code("PE0040")
                .iter()
                .any(|d| d.message.contains("size 12 is not a multiple of align 8")),
            "{}",
            info.diagnostics
        );
        let tables = pointer_tables::pointer_tables(&pe, None, &[]).unwrap();
        assert!(
            !tables
                .iter()
                .any(|t| matches!(t.shape, TableShape::RustVTable { .. })),
            "{tables:#x?}"
        );
    }

    /// Review I-5: a leaf's extent ends where its code says it ends — a
    /// `ret`, then `int3` padding up to a 16-byte-aligned start — not at the
    /// next `RUNTIME_FUNCTION`, which here is past a second leaf.
    #[test]
    fn a_leaf_ends_at_the_padding_after_its_last_return() {
        let (mut code, l) = assemble(|a| {
            let mut entry = a.create_label();
            let mut jump = a.create_label();
            let mut default = a.create_label();
            let mut arms: Vec<CodeLabel> = (0..4).map(|_| a.create_label()).collect();
            a.set_label(&mut entry)?;
            a.cmp(ecx, 3)?;
            a.ja(default)?;
            a.mov(ecx, ecx)?;
            lea_rip(a, iced_x86::Register::RDX, BASE)?;
            a.mov(eax, dword_ptr(rdx + rcx * 4 + TABLE as i32))?;
            a.add(rax, rdx)?;
            a.set_label(&mut jump)?;
            a.jmp(rax)?;
            for (i, arm) in arms.iter_mut().enumerate() {
                a.set_label(arm)?;
                a.mov(eax, 0x5000 + i as u32)?;
                a.ret()?;
            }
            a.set_label(&mut default)?;
            a.mov(eax, 0xDEFAu32)?;
            a.ret()?;
            let mut labels = vec![entry, jump];
            labels.extend(arms);
            Ok(labels)
        });
        let text = BASE + u64::from(TEXT_RVA);
        let padding = text + code.len() as u64;
        // At least two int3, up to the next 16-byte boundary.
        let second = (padding + 2).next_multiple_of(16);
        code.resize((second - text) as usize, 0xCC);
        // The second leaf, then padding, then a framed function.
        code.extend_from_slice(&[0xB8, 1, 0, 0, 0, 0xC3]);
        code.resize(code.len().next_multiple_of(16), 0xCC);
        let framed = text + code.len() as u64;
        code.extend_from_slice(&[0x48, 0x83, 0xEC, 0x28, 0x48, 0x83, 0xC4, 0x28, 0xC3]);
        let file = image(code, rva_table(&l[2..6]), None, &[(framed, framed + 9)]);
        let pe = PeImage::load(&file).unwrap();
        let tables = pointer_tables::pointer_tables(&pe, None, &[]).unwrap();
        let table = only_jump_table(&tables);
        assert_eq!(table.slots, l[2..6]);
        assert_eq!(
            only_site(table).function,
            FunctionExtent::Derived {
                range: (text, padding),
                begin: ExtentEvidence::Section,
                end: ExtentEvidence::Padding,
            },
            "the leaf ends at its padding, not at the framed function {framed:#x}"
        );
    }

    /// Review M-1: `.pdata` is verified ascending by `BeginAddress`, not
    /// free of overlaps. An entry nested inside another ends before it; the
    /// code after the inner entry's end is still the outer function's, not
    /// uncovered leaf code, and its switch is decoded once, as the outer
    /// function's.
    #[test]
    fn a_nested_runtime_function_does_not_uncover_its_outer_function() {
        // Two one-byte `nop`s, then the switch: the outer entry covers all
        // of it, an inner one only the second `nop`. Merged by `EndAddress`
        // order the inner end would win and leave the switch uncovered, to
        // be decoded a second time as leaf code.
        let (code, l) = guarded_switch(|a, default, _| {
            a.nop()?;
            a.nop()?;
            a.cmp(ecx, 3)?;
            a.ja(default)?;
            a.mov(ecx, ecx)
        });
        let file = image(
            code,
            rva_table(&l[3..7]),
            None,
            &[(l[0], l[2]), (l[0] + 1, l[0] + 2)],
        );
        let pe = PeImage::load(&file).unwrap();
        let tables = pointer_tables::pointer_tables(&pe, None, &[]).unwrap();
        let table = only_jump_table(&tables);
        let TableShape::JumpTable { sites, .. } = &table.shape else {
            unreachable!()
        };
        assert_eq!(sites.len(), 1, "decoded once: {sites:#x?}");
        assert_eq!(
            sites[0].function,
            FunctionExtent::Pdata {
                ranges: vec![(l[0], l[2])].into()
            }
        );
    }

    /// R13 fix round 1, M-1: an entry nested inside another and chained to
    /// a primary outside it belongs to that primary's chain on **both**
    /// doors. The empty door decodes it with its primary; a caller naming
    /// the nested entry got the containing entry's unit instead, because
    /// the non-empty door looked at the nesting before the chain. Now the
    /// primary comes first on both, and the switch in the nested entry is a
    /// site of the chain `[P, N]` whichever door asked.
    #[test]
    fn a_nested_fragment_is_its_primarys_on_both_doors() {
        let (code, l) = assemble(|a| {
            for _ in 0..16 {
                a.int3()?;
            }
            msvc_switch_in(a, 4)
        });
        let (outer, nested, primary) = (
            (rva(BASE + u64::from(TEXT_RVA)), rva(l[2]), UNWIND),
            (rva(l[0]), rva(l[2]), (PDATA_RVA + 2 * 12) | 1),
            (rva(l[2]), rva(l[2]) + 1, UNWIND),
        );
        let mut rdata = rva_table(&l[3..7]);
        rdata[(UNWIND - RDATA_RVA) as usize] = 1;
        let file = pe_fixture::Fixture::x64()
            .section(Section::text(code))
            .section(Section::rdata(rdata))
            .exception_directory(PDATA_RVA, &build_exception_blob(&[outer, nested, primary]))
            .build();
        let pe = PeImage::load(&file).unwrap();
        let chain = FunctionExtent::Pdata {
            ranges: vec![(l[2], l[2] + 1), (l[0], l[2])].into(),
        };
        let extents = |tables: &[PtrTable]| -> Vec<FunctionExtent> {
            tables
                .iter()
                .filter_map(|t| match &t.shape {
                    TableShape::JumpTable { sites, .. } => Some(sites),
                    _ => None,
                })
                .flatten()
                .map(|s| s.function.clone())
                .collect()
        };
        let pdata = rdex::read_pe_exception_directory(&pe).unwrap();
        let (empty, diagnostics) =
            pointer_tables::pointer_tables_with_diagnostics(&pe, None, &[]).unwrap();
        assert!(
            extents(&empty).contains(&chain),
            "the empty door decodes the nested entry with its chain: {:#x?}\n{diagnostics}",
            extents(&empty)
        );
        let (named, diagnostics) =
            pointer_tables::pointer_tables_with_diagnostics(&pe, None, &pdata[1..2]).unwrap();
        assert_eq!(
            extents(&named),
            vec![chain],
            "naming the nested entry decodes its primary's chain, as the empty door does:\n{diagnostics}"
        );
    }

    /// `PE0067` (fix round 1, review M-4): a table whose bound reaches past
    /// the end of the section that holds it is not read, and says so under
    /// its own code — a truncation, not the `PE0062` ceiling.
    #[test]
    fn a_table_past_its_section_is_named_under_its_own_code() {
        let (code, l) = guarded_switch(|a, default, _| {
            a.cmp(ecx, 0x3FF)?;
            a.ja(default)?;
            a.mov(ecx, ecx)
        });
        let file = image(code, rva_table(&l[3..7]), None, &[(l[0], l[2])]);
        let pe = PeImage::load(&file).unwrap();
        let (tables, diagnostics) =
            pointer_tables::pointer_tables_with_diagnostics(&pe, None, &[]).unwrap();
        assert!(
            !tables
                .iter()
                .any(|t| matches!(t.shape, TableShape::JumpTable { .. })),
            "{tables:#x?}"
        );
        assert!(
            diagnostics
                .by_code("PE0067")
                .iter()
                .any(|d| d.message.contains("runs past the end of the section")),
            "{diagnostics}"
        );
        assert!(diagnostics.by_code("PE0062").is_empty(), "{diagnostics}");
    }

    /// `PE0063`, the per-image decode budget
    /// (`MAX_DECODE_BYTES_PER_IMAGE`), through the test door that lowers it:
    /// the ranges after it are named, not silently skipped.
    #[test]
    fn the_image_decode_budget_is_named_when_spent() {
        let (code, l) = msvc_switch(4);
        let file = image(code, rva_table(&l[3..7]), None, &[(l[0], l[2])]);
        let pe = PeImage::load(&file).unwrap();
        let (tables, diagnostics) =
            pointer_tables::pointer_tables_with_budgets(&pe, &[], 8, usize::MAX).unwrap();
        assert!(
            !tables
                .iter()
                .any(|t| matches!(t.shape, TableShape::JumpTable { .. })),
            "nothing decoded past the budget: {tables:#x?}"
        );
        assert!(
            diagnostics.by_code("PE0063").iter().any(|d| {
                d.message.contains("decode budget of 8 bytes")
                    && d.message.contains("MAX_DECODE_BYTES_PER_IMAGE")
            }),
            "{diagnostics}"
        );
        // The real budget decodes it.
        let (tables, _) =
            pointer_tables::pointer_tables_with_budgets(&pe, &[], 1 << 20, usize::MAX).unwrap();
        assert_eq!(only_jump_table(&tables).slots, l[3..7]);
    }

    /// `PE0063`, the TLS callback walk (fix round 1, review M-3): an array
    /// longer than `MAX_TLS_CALLBACKS` is walked that far and named, not
    /// cut short silently.
    #[test]
    fn a_tls_callback_array_past_its_ceiling_is_named() {
        use rdex::limits::MAX_TLS_CALLBACKS;
        let stub = BASE + u64::from(TEXT_RVA);
        let far = 0x10_0000u32;
        let count = MAX_TLS_CALLBACKS + 1;
        let mut array = vec![0u8; 8 * count + 8];
        for i in 0..count {
            write64(&mut array, 8 * i, stub);
        }
        let mut rdata = vec![0u8; 0x900];
        rdata[(UNWIND - RDATA_RVA) as usize] = 1;
        write64(&mut rdata, 0x200 + 24, BASE + u64::from(far));
        let file = pe_fixture::Fixture::x64()
            .section(Section::text(vec![0xC3; 16]))
            .section(Section::rdata(rdata))
            .section(Section::new(".tlscb", far, 0x4000_0040, array))
            .exception_directory(
                PDATA_RVA,
                &build_exception_blob(&[(TEXT_RVA, TEXT_RVA + 1, UNWIND)]),
            )
            .directory(9, RDATA_RVA + 0x200, 40)
            .size_of_image(far + 0x10_0000)
            .build();
        let pe = PeImage::load(&file).unwrap();
        let (_, diagnostics) =
            pointer_tables::pointer_tables_with_diagnostics(&pe, None, &[]).unwrap();
        assert!(
            diagnostics
                .by_code("PE0063")
                .iter()
                .any(|d| d.message.contains("MAX_TLS_CALLBACKS")),
            "{diagnostics}"
        );
    }

    /// Review I-2: a mask bounds the index's value, not the table. Here a
    /// table bounded by `and ecx, 7` holds four entries and the function's
    /// second table follows it directly — RVA entries, every one a valid
    /// target of the same function, so nothing in the words stops a read of
    /// eight. The first table ends where the second begins, and says so.
    #[test]
    fn a_masked_table_ends_at_the_next_table_of_its_function() {
        let (code, l) = assemble(|a| {
            let mut entry = a.create_label();
            let mut second = a.create_label();
            let mut default = a.create_label();
            let mut end = a.create_label();
            let mut arms: Vec<CodeLabel> = (0..4).map(|_| a.create_label()).collect();
            a.set_label(&mut entry)?;
            a.cmp(edx, 1)?;
            a.je(second)?;
            a.and(ecx, 7)?;
            lea_rip(a, iced_x86::Register::RDX, BASE)?;
            a.mov(eax, dword_ptr(rdx + rcx * 4 + TABLE as i32))?;
            a.add(rax, rdx)?;
            a.jmp(rax)?;
            a.set_label(&mut second)?;
            a.cmp(ecx, 3)?;
            a.ja(default)?;
            a.mov(ecx, ecx)?;
            lea_rip(a, iced_x86::Register::RDX, BASE)?;
            a.mov(eax, dword_ptr(rdx + rcx * 4 + (TABLE + 16) as i32))?;
            a.add(rax, rdx)?;
            a.jmp(rax)?;
            for (i, arm) in arms.iter_mut().enumerate() {
                a.set_label(arm)?;
                a.mov(eax, 0x5000 + i as u32)?;
                a.ret()?;
            }
            a.set_label(&mut default)?;
            a.mov(eax, 0xDEFAu32)?;
            a.ret()?;
            a.set_label(&mut end)?;
            a.nop()?;
            let mut labels = vec![entry, end];
            labels.extend(arms);
            Ok(labels)
        });
        let mut targets = l[2..6].to_vec();
        targets.extend_from_slice(&l[2..6]);
        let file = image(code, rva_table(&targets), None, &[(l[0], l[1])]);
        let pe = PeImage::load(&file).unwrap();
        let tables = pointer_tables::pointer_tables(&pe, None, &[]).unwrap();
        let first = BASE + u64::from(TABLE);
        let at = |va: u64| {
            tables
                .iter()
                .find(|t| t.va == va && matches!(t.shape, TableShape::JumpTable { .. }))
                .unwrap_or_else(|| panic!("no table at {va:#x}: {tables:#x?}"))
        };
        assert_eq!(at(first).slots, l[2..6], "four entries, not eight");
        assert_eq!(
            at(first).ended_by,
            TableEnd::NextTable { at: first + 16 },
            "ended by the next table of the function"
        );
        assert_eq!(only_site(at(first)).index.bound_source, BoundSource::Mask);
        assert_eq!(at(first + 16).slots, l[2..6]);
    }

    /// Review N-5: a table bounded by a mask and cut at its first entry that
    /// is not a target holds only the entries before it, and only those are
    /// charged to the image's slot budget (the summary's "slot(s) held").
    #[test]
    fn a_masked_table_cut_short_is_charged_what_it_holds() {
        let (code, l) = assemble(|a| {
            let mut entry = a.create_label();
            let mut end = a.create_label();
            let mut arms: Vec<CodeLabel> = (0..4).map(|_| a.create_label()).collect();
            a.set_label(&mut entry)?;
            a.and(ecx, 7)?;
            lea_rip(a, iced_x86::Register::RDX, BASE)?;
            a.mov(eax, dword_ptr(rdx + rcx * 4 + TABLE as i32))?;
            a.add(rax, rdx)?;
            a.jmp(rax)?;
            for (i, arm) in arms.iter_mut().enumerate() {
                a.set_label(arm)?;
                a.mov(eax, 0x5000 + i as u32)?;
                a.ret()?;
            }
            a.set_label(&mut end)?;
            a.nop()?;
            let mut labels = vec![entry, end];
            labels.extend(arms);
            Ok(labels)
        });
        // Four targets, then an RVA that is no instruction of the function.
        let mut rdata = rva_table(&l[2..6]);
        write32(&mut rdata, (TABLE - RDATA_RVA) as usize + 16, 0x0000_0800);
        let file = image(code, rdata, None, &[(l[0], l[1])]);
        let pe = PeImage::load(&file).unwrap();
        let (tables, diagnostics) =
            pointer_tables::pointer_tables_with_diagnostics(&pe, None, &[]).unwrap();
        let table = only_jump_table(&tables);
        assert_eq!(table.slots, l[2..6]);
        assert!(matches!(table.ended_by, TableEnd::NotATarget { .. }));
        let summary = diagnostics.by_code("PE0064")[0].to_string();
        assert!(
            summary.contains("; 4 slot(s) held of MAX_POINTER_TABLE_SLOTS_PER_IMAGE"),
            "the eight entries the mask admits are not all held: {summary}"
        );
    }

    /// Re-review 2, I-2: the one-function invariant is per function, and so
    /// is the cache of what a table was checked against. Two
    /// `RUNTIME_FUNCTION`s, A then B, dispatch over the same eight-entry
    /// table, every entry one of A's instructions: A's site is a jump table,
    /// B's is refused (`PE0060`) — its targets lie in another function —
    /// though A's check of the same table, the same kind and the same bound
    /// came first. A cache keyed by `(table, kind)` alone answers B from A.
    #[test]
    fn a_table_two_functions_read_is_held_to_each_function_on_its_own() {
        let (code, l) = assemble(|a| {
            let mut out = Vec::new();
            let mut arm = a.create_label();
            for f in 0..2 {
                let mut entry = a.create_label();
                let mut jump = a.create_label();
                let mut next = a.create_label();
                let mut end = a.create_label();
                a.set_label(&mut entry)?;
                a.sub(rsp, 0x28)?;
                a.cmp(ecx, 7)?;
                a.ja(next)?;
                a.mov(ecx, ecx)?;
                lea_rip(a, iced_x86::Register::RDX, BASE)?;
                a.mov(eax, dword_ptr(rdx + rcx * 4 + TABLE as i32))?;
                a.add(rax, rdx)?;
                a.set_label(&mut jump)?;
                a.jmp(rax)?;
                a.set_label(&mut next)?;
                a.nop()?;
                if f == 0 {
                    a.set_label(&mut arm)?;
                }
                a.add(rsp, 0x28)?;
                a.ret()?;
                a.set_label(&mut end)?;
                for _ in 0..16 {
                    a.int3()?;
                }
                out.extend([entry, end, jump]);
            }
            out.push(arm);
            Ok(out)
        });
        let [a_begin, a_end, a_jump, b_begin, b_end, b_jump, arm] = l[..] else {
            unreachable!()
        };
        let file = image(
            code,
            rva_table(&[arm; 8]),
            None,
            &[(a_begin, a_end), (b_begin, b_end)],
        );
        let pe = PeImage::load(&file).unwrap();
        let (tables, diagnostics) =
            pointer_tables::pointer_tables_with_diagnostics(&pe, None, &[]).unwrap();
        let table = only_jump_table(&tables);
        assert_eq!(table.va, BASE + u64::from(TABLE));
        let TableShape::JumpTable { sites, .. } = &table.shape else {
            unreachable!()
        };
        let at: Vec<u64> = sites.iter().map(|s| s.index.dispatch_site).collect();
        assert_eq!(
            at,
            [a_jump],
            "only A's dispatch reads a jump table: B's targets are all in A
{diagnostics}"
        );
        assert_eq!(
            sites[0].function,
            FunctionExtent::Pdata {
                ranges: vec![(a_begin, a_end)].into()
            }
        );
        assert!(
            diagnostics.by_code("PE0060").iter().any(|d| d
                .message
                .contains(&format!("read by the dispatch at {b_jump:#x}"))
                && d.message.contains("outside the function")),
            "B's dispatch is refused by the one-function invariant:
{diagnostics}"
        );
    }

    /// One `RUNTIME_FUNCTION` with one dispatch per bound, in order, each
    /// `cmp ecx, bound; ja; lea rdx, [rip+base]; mov eax, [rdx+rcx*4+T];
    /// add rax, rdx; jmp rax` over the one RVA table `T`, whose entries
    /// `entries(arm)` gives from the function's one arm. Returns the file,
    /// the dispatch jumps in order, and the arm.
    fn sites_over_one_table(
        bounds: &[u32],
        entries: impl Fn(u64) -> Vec<u64>,
    ) -> (Vec<u8>, Vec<u64>, u64) {
        let (code, l) = assemble(|a| {
            let mut entry = a.create_label();
            let mut arm = a.create_label();
            let mut end = a.create_label();
            let mut jumps = Vec::new();
            a.set_label(&mut entry)?;
            a.sub(rsp, 0x28)?;
            for &bound in bounds {
                let mut next = a.create_label();
                let mut jump = a.create_label();
                a.cmp(ecx, bound)?;
                a.ja(next)?;
                a.mov(ecx, ecx)?;
                lea_rip(a, iced_x86::Register::RDX, BASE)?;
                a.mov(eax, dword_ptr(rdx + rcx * 4 + TABLE as i32))?;
                a.add(rax, rdx)?;
                a.set_label(&mut jump)?;
                a.jmp(rax)?;
                a.set_label(&mut next)?;
                a.nop()?;
                jumps.push(jump);
            }
            a.set_label(&mut arm)?;
            a.add(rsp, 0x28)?;
            a.ret()?;
            a.set_label(&mut end)?;
            a.int3()?;
            let mut labels = vec![entry, end, arm];
            labels.extend(jumps);
            Ok(labels)
        });
        let file = image(code, rva_table(&entries(l[2])), None, &[(l[0], l[1])]);
        (file, l[3..].to_vec(), l[2])
    }

    /// Outside every function: an address in the image's headers.
    const OUTSIDE: u64 = BASE + 0x10;

    /// Re-review 3, N-2 (A1): a site whose bound reaches past what an
    /// earlier site of the same function checked resumes at the **first**
    /// entry not yet checked. Bounds 3 then 7; entry 4 — the first past the
    /// first check — is outside the function: the second site is refused at
    /// entry 4, and the table holds the first site's four entries.
    #[test]
    fn a_resumed_check_reads_the_first_entry_past_the_last_one() {
        let (file, jumps, _) = sites_over_one_table(&[3, 7], |arm| {
            let mut table = vec![arm; 8];
            table[4] = OUTSIDE;
            table
        });
        let pe = PeImage::load(&file).unwrap();
        let (tables, diagnostics) =
            pointer_tables::pointer_tables_with_diagnostics(&pe, None, &[]).unwrap();
        let table = only_jump_table(&tables);
        let TableShape::JumpTable { sites, .. } = &table.shape else {
            unreachable!()
        };
        let at: Vec<u64> = sites.iter().map(|s| s.index.dispatch_site).collect();
        assert_eq!(
            at,
            [jumps[0]],
            "the second site's entry 4 is outside the function:
{diagnostics}"
        );
        assert_eq!(table.slots.len(), 4);
        assert!(
            diagnostics.by_code("PE0060").iter().any(|d| d
                .message
                .contains(&format!("read by the dispatch at {:#x}", jumps[1]))
                && d.message.contains("at entry 4,")),
            "{diagnostics}"
        );
    }

    /// Re-review 3, N-2 (A2): a resumed check keeps what the earlier read
    /// found. Bounds 3 then 7; entries 4 to 7 are null. The extension holds
    /// no target of its own, but the table does (entries 0 to 3): both sites
    /// are held, the table's eight entries with holes at 4 to 7.
    #[test]
    fn a_resumed_check_keeps_the_targets_it_already_found() {
        let (file, jumps, arm) = sites_over_one_table(&[3, 7], |arm| {
            let mut table = vec![arm; 8];
            table[4..].fill(0);
            table
        });
        let pe = PeImage::load(&file).unwrap();
        let (tables, diagnostics) =
            pointer_tables::pointer_tables_with_diagnostics(&pe, None, &[]).unwrap();
        let table = only_jump_table(&tables);
        let TableShape::JumpTable { sites, holes, .. } = &table.shape else {
            unreachable!()
        };
        let at: Vec<u64> = sites.iter().map(|s| s.index.dispatch_site).collect();
        assert_eq!(
            at, jumps,
            "both sites are jump tables:
{diagnostics}"
        );
        assert_eq!(table.slots, [arm, arm, arm, arm, 0, 0, 0, 0]);
        assert_eq!(holes, &[4, 5, 6, 7]);
    }

    /// Re-review 3, N-2: the covered branch. Bounds 7 then 3; entry 4 is
    /// outside the function. The first site reads to entry 4 and is refused
    /// there; the second is answered from that check without reading again
    /// and holds its own four entries: five entries read to check, four to
    /// hold.
    #[test]
    fn a_smaller_site_after_a_refused_larger_one_is_answered_from_its_check() {
        let (file, jumps, _) = sites_over_one_table(&[7, 3], |arm| {
            let mut table = vec![arm; 8];
            table[4] = OUTSIDE;
            table
        });
        let pe = PeImage::load(&file).unwrap();
        let (tables, diagnostics) =
            pointer_tables::pointer_tables_with_diagnostics(&pe, None, &[]).unwrap();
        let table = only_jump_table(&tables);
        let TableShape::JumpTable { sites, .. } = &table.shape else {
            unreachable!()
        };
        let at: Vec<u64> = sites.iter().map(|s| s.index.dispatch_site).collect();
        assert_eq!(at, [jumps[1]], "{diagnostics}");
        assert_eq!(table.slots.len(), 4);
        let summary = diagnostics.by_code("PE0064")[0].to_string();
        assert!(
            summary.contains(" 9 table entr(ies) read to check or hold them"),
            "five entries read to check (to the bad one), four to hold: {summary}"
        );
    }

    /// Re-review 3, M-2: the summary's count of table entries read is taken
    /// at each decode, and a two-level table's index bytes are decodes too.
    /// One MSVC x64 byte-indexed switch: a ten-byte index table (`movzx eax,
    /// byte [rdx+rcx+I]`) over a two-entry RVA table — ten index bytes, two
    /// entries checked, two held: fourteen.
    #[test]
    fn a_byte_index_table_s_bytes_are_counted_as_read() {
        const INDEX: u32 = TABLE + 0x40;
        let (code, l) = assemble(|a| {
            let mut entry = a.create_label();
            let mut end = a.create_label();
            let mut default = a.create_label();
            let mut arms: Vec<CodeLabel> = (0..2).map(|_| a.create_label()).collect();
            a.set_label(&mut entry)?;
            a.cmp(ecx, 9)?;
            a.ja(default)?;
            a.mov(ecx, ecx)?;
            lea_rip(a, iced_x86::Register::RDX, BASE)?;
            a.movzx(eax, byte_ptr(rdx + rcx + INDEX as i32))?;
            a.mov(eax, dword_ptr(rdx + rax * 4 + TABLE as i32))?;
            a.add(rax, rdx)?;
            a.jmp(rax)?;
            for (i, arm) in arms.iter_mut().enumerate() {
                a.set_label(arm)?;
                a.mov(eax, 0x5000 + i as u32)?;
                a.ret()?;
            }
            a.set_label(&mut default)?;
            a.mov(eax, 0xDEFAu32)?;
            a.ret()?;
            a.set_label(&mut end)?;
            a.nop()?;
            let mut labels = vec![entry, end];
            labels.extend(arms);
            Ok(labels)
        });
        let mut rdata = rva_table(&l[2..4]);
        for i in 0..10usize {
            rdata[(INDEX - RDATA_RVA) as usize + i] = (i % 2) as u8;
        }
        let file = image(code, rdata, None, &[(l[0], l[1])]);
        let pe = PeImage::load(&file).unwrap();
        let (tables, diagnostics) =
            pointer_tables::pointer_tables_with_diagnostics(&pe, None, &[]).unwrap();
        let table = only_jump_table(&tables);
        assert!(
            matches!(
                table.shape,
                TableShape::JumpTable {
                    kind: JumpTableKind::ByteIndexed { index_len: 10, .. },
                    ..
                }
            ),
            "{:?}",
            table.shape
        );
        assert_eq!(table.slots, l[2..4]);
        let summary = diagnostics.by_code("PE0064")[0].to_string();
        assert!(
            summary.contains(" 14 table entr(ies) read to check or hold them"),
            "ten index bytes, two entries checked, two held: {summary}"
        );
    }

    /// Review N-1: MSVC pads a switch's own `jmp rax` with `int3` up to the
    /// 16-byte-aligned case blocks after it. That padding is inside the
    /// function — it does not end a leaf's extent, and the table's targets
    /// after it are kept (kernelbase lost three tables to it in round 1).
    #[test]
    fn padding_after_a_dispatch_jump_is_inside_the_function() {
        let build = |pad: usize| {
            assemble(|a| {
                let mut entry = a.create_label();
                let mut jump = a.create_label();
                let mut default = a.create_label();
                let mut arms: Vec<CodeLabel> = (0..4).map(|_| a.create_label()).collect();
                a.set_label(&mut entry)?;
                a.cmp(ecx, 3)?;
                a.ja(default)?;
                a.mov(ecx, ecx)?;
                lea_rip(a, iced_x86::Register::RDX, BASE)?;
                a.mov(eax, dword_ptr(rdx + rcx * 4 + TABLE as i32))?;
                a.add(rax, rdx)?;
                a.set_label(&mut jump)?;
                a.jmp(rax)?;
                for _ in 0..pad {
                    a.int3()?;
                }
                for (i, arm) in arms.iter_mut().enumerate() {
                    a.set_label(arm)?;
                    a.mov(eax, 0x5000 + i as u32)?;
                    a.ret()?;
                }
                a.set_label(&mut default)?;
                a.mov(eax, 0xDEFAu32)?;
                a.ret()?;
                let mut labels = vec![entry, jump];
                labels.extend(arms);
                Ok(labels)
            })
        };
        // Pad from the end of the `jmp rax` to the next 16-byte boundary,
        // at least two `int3`.
        let (_, probe) = build(0);
        let after_jump = probe[1] + 2;
        let pad = ((after_jump + 2).next_multiple_of(16) - after_jump) as usize;
        let (mut code, l) = build(pad);
        assert_eq!(l[2] % 16, 0, "case 0 is aligned");
        let text = BASE + u64::from(TEXT_RVA);
        code.resize(code.len().next_multiple_of(16), 0xCC);
        let framed = text + code.len() as u64;
        code.extend_from_slice(&[0x48, 0x83, 0xEC, 0x28, 0x48, 0x83, 0xC4, 0x28, 0xC3]);
        let file = image(code, rva_table(&l[2..6]), None, &[(framed, framed + 9)]);
        let pe = PeImage::load(&file).unwrap();
        let (tables, diagnostics) =
            pointer_tables::pointer_tables_with_diagnostics(&pe, None, &[]).unwrap();
        let table = tables
            .iter()
            .find(|t| matches!(t.shape, TableShape::JumpTable { .. }))
            .unwrap_or_else(|| panic!("the table is lost:\n{diagnostics}"));
        assert_eq!(table.slots, l[2..6]);
        let FunctionExtent::Derived { range, .. } = only_site(table).function else {
            panic!("{:?}", only_site(table).function)
        };
        assert!(
            range.1 > l[5],
            "the extent {range:x?} ends before the last case"
        );
    }

    /// Re-review 2, M-5: the other half of the dispatch rule. A jump through
    /// an indexed slot with no base register — MSVC x86's switch shape
    /// `jmp [reg*4+table]`, encodable in x64 code as `jmp [rcx*8+disp32]` —
    /// is a dispatch like `jmp rax`, not a tail call through a fixed slot:
    /// the `int3` padding after it is inside the function. Here a leaf opens
    /// with such a dispatch, padded to an aligned second switch; the second
    /// switch's extent begins at the section (the leaf's start), not at the
    /// aligned instruction after the padding. The padding rule is read in
    /// x64 leaf code only, so the case is x64.
    #[test]
    fn padding_after_an_indexed_jump_through_memory_is_inside_the_function() {
        let build = |pad: usize| {
            assemble(|a| {
                let mut entry = a.create_label();
                let mut first = a.create_label();
                let mut second = a.create_label();
                let mut default = a.create_label();
                let mut arms: Vec<CodeLabel> = (0..4).map(|_| a.create_label()).collect();
                a.set_label(&mut entry)?;
                a.cmp(ecx, 3)?;
                a.ja(default)?;
                a.set_label(&mut first)?;
                a.jmp(qword_ptr(rcx * 8 + 0x1000))?;
                for _ in 0..pad {
                    a.int3()?;
                }
                a.set_label(&mut second)?;
                a.cmp(ecx, 3)?;
                a.ja(default)?;
                a.mov(ecx, ecx)?;
                lea_rip(a, iced_x86::Register::RDX, BASE)?;
                a.mov(eax, dword_ptr(rdx + rcx * 4 + TABLE as i32))?;
                a.add(rax, rdx)?;
                a.jmp(rax)?;
                for (i, arm) in arms.iter_mut().enumerate() {
                    a.set_label(arm)?;
                    a.mov(eax, 0x5000 + i as u32)?;
                    a.ret()?;
                }
                a.set_label(&mut default)?;
                a.mov(eax, 0xDEFAu32)?;
                a.ret()?;
                let mut labels = vec![entry, first, second];
                labels.extend(arms);
                Ok(labels)
            })
        };
        // Pad from the end of the first jump (7 bytes) to the next 16-byte
        // boundary, at least two `int3`.
        let (_, probe) = build(0);
        let after_jump = probe[1] + 7;
        let pad = ((after_jump + 2).next_multiple_of(16) - after_jump) as usize;
        let (mut code, l) = build(pad);
        assert_eq!(l[2] % 16, 0, "the second switch is aligned");
        let text = BASE + u64::from(TEXT_RVA);
        assert_eq!(l[0], text);
        code.resize(code.len().next_multiple_of(16), 0xCC);
        let framed = text + code.len() as u64;
        code.extend_from_slice(&[0x48, 0x83, 0xEC, 0x28, 0x48, 0x83, 0xC4, 0x28, 0xC3]);
        let file = image(code, rva_table(&l[3..7]), None, &[(framed, framed + 9)]);
        let pe = PeImage::load(&file).unwrap();
        let (tables, diagnostics) =
            pointer_tables::pointer_tables_with_diagnostics(&pe, None, &[]).unwrap();
        let table = tables
            .iter()
            .find(|t| t.va == BASE + u64::from(TABLE))
            .unwrap_or_else(|| {
                panic!(
                    "the second switch's table is lost:
{diagnostics}"
                )
            });
        assert_eq!(table.slots, l[3..7]);
        let FunctionExtent::Derived { range, begin, .. } = &only_site(table).function else {
            panic!("{:?}", only_site(table).function)
        };
        assert_eq!(
            (range.0, *begin),
            (text, ExtentEvidence::Section),
            "the padding after `jmp [rcx*8+disp32]` at {:#x} ended the function",
            l[1]
        );
    }

    /// A range `.pdata` does not vouch for (x86) is held to "below the
    /// table" when the table follows the dispatch in its code section: MSVC
    /// x86 lays the table right after the function, so an entry past the
    /// table is in the next function whatever range the caller passed. A
    /// caller range that runs over the table and the function after it must
    /// not let such an entry through.
    #[test]
    fn an_unvouched_range_does_not_reach_past_its_own_table() {
        use pe_fixture::PREFERRED_BASE_32;
        let base = PREFERRED_BASE_32;
        let ip = base + u64::from(TEXT_RVA);
        let body = |table_va: u32| {
            let mut a = CodeAssembler::new(32).unwrap();
            let mut entry = a.create_label();
            let mut jump = a.create_label();
            let mut default = a.create_label();
            let mut arms: Vec<CodeLabel> = (0..3).map(|_| a.create_label()).collect();
            a.set_label(&mut entry).unwrap();
            a.cmp(ecx, 3).unwrap();
            a.ja(default).unwrap();
            a.set_label(&mut jump).unwrap();
            a.jmp(dword_ptr(ecx * 4 + table_va)).unwrap();
            for (i, arm) in arms.iter_mut().enumerate() {
                a.set_label(arm).unwrap();
                a.mov(eax, 0x5000 + i as u32).unwrap();
                a.ret().unwrap();
            }
            a.set_label(&mut default).unwrap();
            a.ret().unwrap();
            let result = a
                .assemble_options(ip, BlockEncoderOptions::RETURN_NEW_INSTRUCTION_OFFSETS)
                .unwrap();
            let mut labels = vec![entry, jump];
            labels.extend(arms);
            let labels: Vec<u64> = labels.iter().map(|l| result.label_ip(l).unwrap()).collect();
            (result.inner.code_buffer, labels)
        };
        let (probe, _) = body(0x1000_1000);
        let table_rva = (TEXT_RVA + probe.len() as u32).next_multiple_of(4);
        let table_va = base + u64::from(table_rva);
        let (mut code, l) = body(table_va as u32);
        code.resize((table_rva - TEXT_RVA) as usize, 0xCC);
        // The fourth entry points past the table, into the next function.
        let next = table_va + 16;
        for target in [l[2], l[3], l[4], next] {
            code.extend_from_slice(&(target as u32).to_le_bytes());
        }
        code.extend_from_slice(&[0xB8, 0x99, 0x99, 0, 0, 0xC3]);
        let file = pe_fixture::Fixture::x86()
            .section(Section::text(code.clone()))
            .section(Section::rdata(vec![0; 0x10]))
            .build();
        let pe = PeImage::load(&file).unwrap();
        // The caller's range covers the whole section.
        let range = PeRuntimeFunction::from_bytes(
            &[
                TEXT_RVA.to_le_bytes(),
                (TEXT_RVA + code.len() as u32).to_le_bytes(),
                0u32.to_le_bytes(),
            ]
            .concat()
            .try_into()
            .unwrap(),
        );
        let (tables, diagnostics) =
            pointer_tables::jump_tables_in_with_diagnostics(&pe, &range).unwrap();
        assert!(tables.is_empty(), "{tables:#x?}");
        assert!(
            diagnostics
                .by_code("PE0060")
                .iter()
                .any(|d| d.message.contains(&format!("{next:#x}"))),
            "{diagnostics}"
        );
    }

    /// `PE0061`: an indexed table entry reaches the jump but nothing bounds
    /// the index — named, not guessed. `PE0062`: a bound above
    /// `MAX_JUMP_TABLE_ENTRIES` — named, not read. `PE0064`: the summary,
    /// once.
    #[test]
    fn an_unbounded_and_an_oversized_dispatch_are_named() {
        let dispatch = |bound: Option<i32>| {
            assemble(|a| {
                let mut entry = a.create_label();
                let mut end = a.create_label();
                let mut default = a.create_label();
                a.set_label(&mut entry)?;
                if let Some(bound) = bound {
                    a.cmp(ecx, bound)?;
                    a.ja(default)?;
                }
                a.mov(ecx, ecx)?;
                lea_rip(a, iced_x86::Register::RDX, BASE)?;
                a.mov(eax, dword_ptr(rdx + rcx * 4 + TABLE as i32))?;
                a.add(rax, rdx)?;
                a.jmp(rax)?;
                a.set_label(&mut default)?;
                a.ret()?;
                a.set_label(&mut end)?;
                a.nop()?;
                Ok(vec![entry, end])
            })
        };
        for (bound, code, needle) in [
            (None, "PE0061", "bounds the index"),
            (Some(0x1_0000), "PE0062", "MAX_JUMP_TABLE_ENTRIES"),
        ] {
            let (code_bytes, l) = dispatch(bound);
            let file = image(code_bytes, rva_table(&[]), None, &[(l[0], l[1])]);
            let pe = PeImage::load(&file).unwrap();
            let (tables, diagnostics) =
                pointer_tables::pointer_tables_with_diagnostics(&pe, None, &[]).unwrap();
            assert!(
                !tables
                    .iter()
                    .any(|t| matches!(t.shape, TableShape::JumpTable { .. })),
                "{code}"
            );
            assert!(
                diagnostics
                    .by_code(code)
                    .iter()
                    .any(|d| d.message.contains(needle)),
                "{code}: {diagnostics}"
            );
            assert_eq!(diagnostics.by_code("PE0064").len(), 1, "{diagnostics}");
        }
    }

    /// `PE0063`: a data-scan run of more than `MAX_POINTER_TABLE_SLOTS`
    /// code pointers ends at the ceiling, by name, and the scan goes on; a
    /// `RUNTIME_FUNCTION` longer than `MAX_FUNCTION_DECODE_BYTES` is decoded
    /// up to the cap, by name.
    #[test]
    fn the_run_and_the_decode_ceilings_are_named() {
        use rdex::limits::{MAX_FUNCTION_DECODE_BYTES, MAX_POINTER_TABLE_SLOTS};
        // One stub, and a .rdata of MAX + 1 pointers to it, far above.
        let stub = BASE + u64::from(TEXT_RVA);
        let slots = MAX_POINTER_TABLE_SLOTS + 1;
        let mut pointers = vec![0u8; 8 * slots + 8];
        for i in 0..slots {
            write64(&mut pointers, 8 + 8 * i, stub);
        }
        let far = 0x10_0000u32;
        let rdata = Section::new(".rdata2", far, 0x4000_0040, pointers);
        let mut unwind = vec![0u8; 0x100];
        unwind[0] = 1;
        let file = pe_fixture::Fixture::x64()
            .section(Section::text(vec![0xC3; 16]))
            .section(Section::rdata(unwind))
            .section(rdata)
            .exception_directory(
                PDATA_RVA,
                &build_exception_blob(&[(TEXT_RVA, TEXT_RVA + 1, RDATA_RVA)]),
            )
            .size_of_image(far + 0x90_0000)
            .build();
        let pe = PeImage::load(&file).unwrap();
        let (tables, diagnostics) =
            pointer_tables::pointer_tables_with_diagnostics(&pe, None, &[]).unwrap();
        let first = tables
            .iter()
            .find(|t| t.va == BASE + u64::from(far) + 8)
            .unwrap();
        assert_eq!(
            (first.slots.len(), &first.ended_by),
            (
                MAX_POINTER_TABLE_SLOTS,
                &TableEnd::Ceiling {
                    slots: MAX_POINTER_TABLE_SLOTS
                }
            )
        );
        // The one pointer after the ceiling is a lone code pointer, not a
        // table (a table is two or more slots, review M-6).
        assert!(
            !tables
                .iter()
                .any(|t| t.va == first.va + 8 * MAX_POINTER_TABLE_SLOTS as u64),
            "the lone pointer after the ceiling is not a table"
        );
        assert!(
            diagnostics
                .by_code("PE0063")
                .iter()
                .any(|d| d.message.contains("MAX_POINTER_TABLE_SLOTS")),
            "{diagnostics}"
        );
        // A function range longer than the decode cap.
        let long = MAX_FUNCTION_DECODE_BYTES + 0x1000;
        let mut unwind = vec![0u8; 0x100];
        unwind[0] = 1;
        let file = pe_fixture::Fixture::x64()
            .section(Section::rdata(unwind))
            .section(Section::new(
                ".text",
                far,
                0x6000_0020,
                vec![0xC3; long as usize],
            ))
            .exception_directory(
                PDATA_RVA,
                &build_exception_blob(&[(far, far + long, RDATA_RVA)]),
            )
            .size_of_image(far + long + 0x1000)
            .build();
        let pe = PeImage::load(&file).unwrap();
        let (_, diagnostics) =
            pointer_tables::pointer_tables_with_diagnostics(&pe, None, &[]).unwrap();
        assert!(
            diagnostics
                .by_code("PE0063")
                .iter()
                .any(|d| d.message.contains("MAX_FUNCTION_DECODE_BYTES")),
            "{diagnostics}"
        );
    }

    /// `PE0065`: an x64 image with no exception directory, asked with no
    /// ranges, says why no jump table was decoded. `PE0066`: a fragment
    /// whose chained copy names no entry is decoded as its own function,
    /// by name.
    #[test]
    fn no_pdata_and_a_broken_chain_are_named() {
        let (code, l) = msvc_switch(4);
        let file = image(code.clone(), rva_table(&l[3..7]), None, &[]);
        let pe = PeImage::load(&file).unwrap();
        let (tables, diagnostics) =
            pointer_tables::pointer_tables_with_diagnostics(&pe, None, &[]).unwrap();
        assert!(
            !tables
                .iter()
                .any(|t| matches!(t.shape, TableShape::JumpTable { .. }))
        );
        assert_eq!(diagnostics.by_code("PE0065").len(), 1, "{diagnostics}");
        // A second entry whose UNWIND_INFO chains (flags 4) to a copy that
        // matches no entry of the table.
        let mut rdata = rva_table(&l[3..7]);
        let chained = UNWIND as usize - RDATA_RVA as usize + 0x40;
        rdata.resize(0x900, 0);
        rdata[chained] = 0x01 | (4 << 3);
        write32(&mut rdata, chained + 4, 0x0F00);
        write32(&mut rdata, chained + 8, 0x0F10);
        write32(&mut rdata, chained + 12, UNWIND);
        rdata[(UNWIND - RDATA_RVA) as usize] = 1;
        let entries = [
            (rva(l[0]), rva(l[2]), UNWIND),
            (rva(l[2]), rva(l[2]) + 1, UNWIND + 0x40),
        ];
        let file = pe_fixture::Fixture::x64()
            .section(Section::text(code))
            .section(Section::rdata(rdata))
            .exception_directory(PDATA_RVA, &build_exception_blob(&entries))
            .build();
        let pe = PeImage::load(&file).unwrap();
        let (tables, diagnostics) =
            pointer_tables::pointer_tables_with_diagnostics(&pe, None, &[]).unwrap();
        assert_eq!(diagnostics.by_code("PE0066").len(), 1, "{diagnostics}");
        assert_eq!(only_jump_table(&tables).slots, l[3..7]);
    }
}

/// The memory door reads a mapped image the way the file door reads the
/// file; a `TypeInfo` recovered from another image is refused, not used to
/// label this one's tables.
#[test]
fn the_doors_agree_and_a_foreign_type_info_is_refused() {
    for expected in rtti_fixture::all_images() {
        let image = PeImage::load(&expected.file).unwrap();
        let file = pointer_tables::pointer_tables(&image, None, &[]).unwrap();
        let memory =
            pointer_tables::pointer_tables_from_memory(&image.as_memory(), image.base(), None, &[])
                .unwrap();
        assert_eq!(memory, file, "{}", expected.name);
    }
    // The x86 twin: another base and another width.
    let msvc = rtti_fixture::msvc_image(rtti_fixture::Width::X64);
    let twin = rtti_fixture::msvc_image(rtti_fixture::Width::X86);
    let msvc_image = PeImage::load(&msvc.file).unwrap();
    let foreign = rtti::recover_types(&PeImage::load(&twin.file).unwrap(), None).unwrap();
    assert!(matches!(
        pointer_tables::pointer_tables_with_diagnostics(&msvc_image, Some(&foreign), &[]),
        Err(pointer_tables::PointerTablesError::TypesForAnotherImage { .. })
    ));
}

/// A `PtrTable` round-trips through JSON under the `serde` feature — the
/// `Cow<'static, str>` names come back owned (critique item 63).
#[cfg(feature = "serde")]
#[test]
fn a_table_list_round_trips_through_json() {
    let mut all = Vec::new();
    for expected in rtti_fixture::all_images() {
        let image = PeImage::load(&expected.file).unwrap();
        all.extend(pointer_tables::pointer_tables(&image, None, &[]).unwrap());
    }
    for fixture in jump_table_fixture::all_images() {
        let image = PeImage::load(&fixture.file).unwrap();
        all.extend(pointer_tables::pointer_tables(&image, None, &[]).unwrap());
    }
    let com = synthetic::com_image();
    let com = PeImage::load(&com.file).unwrap();
    all.extend(pointer_tables::pointer_tables(&com, None, &[]).unwrap());
    assert!(
        all.iter()
            .any(|t| matches!(t.shape, TableShape::ComVTable { .. }))
    );
    assert!(
        all.iter()
            .any(|t| matches!(t.shape, TableShape::JumpTable { .. }))
    );
    let json = serde_json::to_vec(&all).unwrap();
    let back: Vec<PtrTable> = serde_json::from_slice(&json).unwrap();
    assert_eq!(back, all);
}
