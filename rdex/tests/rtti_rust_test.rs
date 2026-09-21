//! Rust trait-object vtables against the blind fixture (wave 6 task 6, Step
//! 4, review-protocol seat 2): the `rust-x64` image's seventeen tables —
//! nine accepted, three refused by the rule, five adjudicated — every one
//! passed **without editing the fixture**, under the controller's ruling
//! (c): the host's rustc 1.98.1 layouts are the rule — a no-drop type's
//! `drop_in_place` slot is null, a `where Self: Sized` method has no slot,
//! `Sub: A + B` lays `[drop, size, align, a.., b.., vptr(B), s..]` with the
//! trait-upcasting pointer continuing the run. The readings taken for the
//! six adjudications are stated beside each.

mod pe_fixture;
mod rtti_fixture;

use rdex::pe_image::PeImage;
use rdex::rtti::{self, SlotKind, SymbolSource, VTableEnd, VTableHeader};
use rtti_fixture::RustVerdict;

fn recover() -> (rtti_fixture::ExpectedImage, rtti::TypeInfo) {
    let image = rtti_fixture::rust_image();
    let pe = PeImage::load(&image.file).unwrap();
    let info = rtti::recover_types(&pe, None).unwrap();
    info.validate().unwrap();
    (image, info)
}

/// The header at `va`, or a red naming the table.
fn header_at<'a>(
    info: &'a rtti::TypeInfo,
    name: &str,
    va: u64,
) -> (&'a rtti::VTable, &'a rtti::RustHeader) {
    let vtable = info.vtable_at(va).unwrap_or_else(|| {
        panic!(
            "{name}: no Rust vtable at {va:#x}; found {:?}",
            info.vtables.iter().map(|v| v.va).collect::<Vec<_>>()
        )
    });
    let VTableHeader::Rust(header) = &vtable.header else {
        panic!("{name}: {:?} is not a Rust header", vtable.header);
    };
    (vtable, header)
}

#[test]
fn every_rust_fixture_table_is_read_as_the_host_lays_it() {
    let (image, info) = recover();
    eprintln!("rust-x64: diagnostics:\n{}", info.diagnostics);
    assert_eq!(info.abi_seen, vec![rtti::Abi::Rust]);
    let mut accepted = 0;
    let mut refused = 0;
    let mut adjudicated = 0;
    for table in &image.rust_tables {
        let slots = |v: &rtti::VTable| v.slots.iter().map(|s| s.va).collect::<Vec<_>>();
        match &table.verdict {
            RustVerdict::Accept => {
                let (vtable, header) = header_at(&info, table.name, table.va);
                assert_eq!(
                    header.drop_in_place,
                    Some(table.drop_in_place),
                    "{}: drop",
                    table.name
                );
                assert_eq!(
                    (header.size, header.align),
                    (table.size, table.align),
                    "{}",
                    table.name
                );
                assert_eq!(
                    slots(vtable),
                    table.methods,
                    "{}: methods (ended by {:?})",
                    table.name,
                    vtable.ended_by
                );
                assert!(
                    vtable
                        .slots
                        .iter()
                        .all(|s| s.kind == SlotKind::FunctionEntry),
                    "{}",
                    table.name
                );
                assert_eq!(
                    vtable.symbol_source,
                    SymbolSource::None,
                    "{}: no PDB here",
                    table.name
                );
                accepted += 1;
            }
            RustVerdict::Reject(why) => {
                assert!(
                    info.vtable_at(table.va).is_none(),
                    "{}: refused by the rule ({why}) but reported",
                    table.name
                );
                let named = info
                    .diagnostics
                    .by_code("PE0040")
                    .iter()
                    .any(|d| d.message.contains(&format!("{:#x}", table.va)));
                assert!(
                    named,
                    "{}: the refusal ({why}) is not named in PE0040",
                    table.name
                );
                refused += 1;
            }
            RustVerdict::Adjudicate(adjudication) => {
                adjudicated += 1;
                match table.name {
                    // (c): the header is `[null | code, size, align]`.
                    "no_drop_i32_dyn_debug" => {
                        let (vtable, header) = header_at(&info, table.name, table.va);
                        assert_eq!(header.drop_in_place, None);
                        assert_eq!((header.size, header.align), (4, 4));
                        assert_eq!(slots(vtable), table.methods);
                    }
                    // (c): the upcast pointer is a TraitVPtr slot and the run
                    // continues: a, b, vptr(B), s.
                    "upcast_sub_a_b" => {
                        let (vtable, _) = header_at(&info, table.name, table.va);
                        let kinds: Vec<SlotKind> = vtable.slots.iter().map(|s| s.kind).collect();
                        assert_eq!(
                            kinds,
                            [
                                SlotKind::FunctionEntry,
                                SlotKind::FunctionEntry,
                                SlotKind::TraitVPtr,
                                SlotKind::FunctionEntry
                            ],
                            "{}: {:?}",
                            table.name,
                            vtable.ended_by
                        );
                        assert_eq!(&slots(vtable)[..2], &table.methods[..]);
                        let b = image
                            .rust_tables
                            .iter()
                            .find(|t| t.name == "vtable_of_b_for_t")
                            .unwrap();
                        assert_eq!(
                            vtable.slots[2].va, b.va,
                            "the upcast slot points at <T as B>::{{vtable}}"
                        );
                    }
                    // Reading A without symbols: the bytes cannot separate a
                    // fourth method from an adjacent fn slice — methods: 4,
                    // a documented limit.
                    "vtable_then_fn_slice" => {
                        let (vtable, _) = header_at(&info, table.name, table.va);
                        assert_eq!(slots(vtable).len(), 4, "{}", table.name);
                        assert!(
                            matches!(vtable.ended_by, VTableEnd::NotCode { value: 0, .. }),
                            "{:?}",
                            vtable.ended_by
                        );
                    }
                    // Reading B: a header at slot k starts a new table —
                    // two tables of one method each, the first ended by the
                    // second's header.
                    "two_adjacent_vtables" => {
                        let (vtable, _) = header_at(&info, table.name, table.va);
                        assert_eq!(slots(vtable), table.methods);
                        assert_eq!(vtable.ended_by, VTableEnd::NextHeader { at: table.va + 32 });
                    }
                    "two_adjacent_vtables (second)" => {
                        let (vtable, header) = header_at(&info, table.name, table.va);
                        assert_eq!(slots(vtable), table.methods);
                        assert_eq!((header.size, header.align), (16, 8));
                    }
                    other => panic!(
                        "an adjudication this test does not read: {other} ({})",
                        adjudication.subject
                    ),
                }
            }
        }
    }
    eprintln!(
        "rust-x64: {accepted} accepted, {refused} refused by name, {adjudicated} adjudicated tables read as ruled"
    );
    // Nine, three and five by the fixture's own verdicts (seat 2's report
    // says 8/3/6: a miscount in the prose, not in the fixture).
    assert_eq!((accepted, refused, adjudicated), (9, 3, 5));
    // The fn slice is not a vtable, and nothing else is reported.
    for (va, _) in &image.fn_slices {
        assert!(
            info.vtable_at(*va).is_none(),
            "the fn slice at {va:#x} is not a vtable"
        );
    }
    let expected: std::collections::BTreeSet<u64> = image
        .rust_tables
        .iter()
        .filter(|t| !matches!(t.verdict, RustVerdict::Reject(_)))
        .map(|t| t.va)
        .collect();
    let got: std::collections::BTreeSet<u64> = info.vtables.iter().map(|v| v.va).collect();
    assert_eq!(got, expected, "exactly the fixture's tables, no more");
    assert!(info.vtables.windows(2).all(|w| w[0].va < w[1].va));
}

/// Rule 3: `align` read as `size` (the brief's injection) — swapping the
/// two header words of `circle_dyn_shape` (16, 8 → 8, 16) must be red on
/// the header, and writing `align = 3` must refuse the table.
#[test]
fn align_read_as_size_is_red() {
    let (image, info) = recover();
    let circle = image
        .rust_tables
        .iter()
        .find(|t| t.name == "circle_dyn_shape")
        .unwrap();
    let (_, header) = header_at(&info, circle.name, circle.va);
    assert_ne!(
        (header.align, header.size),
        (circle.size, circle.align),
        "the two words are not interchangeable here"
    );
    assert_eq!((header.size, header.align), (16, 8));
    // Now the injection: a fixture whose size and align are swapped.
    let mut image = rtti_fixture::rust_image();
    let file = &mut image.file;
    let rva = circle.va - image.base;
    let at = file_offset(file, rva as u32);
    file[at + 8..at + 16].copy_from_slice(&8u64.to_le_bytes());
    file[at + 16..at + 24].copy_from_slice(&16u64.to_le_bytes());
    let pe = PeImage::load(file).unwrap();
    let info = rtti::recover_types(&pe, None).unwrap();
    let (_, header) = header_at(&info, circle.name, circle.va);
    let red = std::panic::catch_unwind(|| {
        assert_eq!(
            (header.size, header.align),
            (circle.size, circle.align),
            "circle_dyn_shape: header"
        );
    });
    let red = red.unwrap_err();
    let red = red.downcast_ref::<String>().cloned().unwrap_or_default();
    eprintln!("rule 3 (align as size): {red}");
    assert!(red.contains("header"));
    // align 3: refused by name.
    let mut image = rtti_fixture::rust_image();
    let at = file_offset(&image.file, rva as u32);
    image.file[at + 16..at + 24].copy_from_slice(&3u64.to_le_bytes());
    let pe = PeImage::load(&image.file).unwrap();
    let info = rtti::recover_types(&pe, None).unwrap();
    assert!(info.vtable_at(circle.va).is_none());
    let note = info
        .diagnostics
        .by_code("PE0040")
        .iter()
        .find(|d| d.message.contains("align 3"))
        .map(|d| d.to_string())
        .unwrap();
    eprintln!("rule 3 (align 3): {note}");
}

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

/// A PE32 image is named, not scanned, for Rust vtables.
#[test]
fn a_pe32_image_is_named_not_scanned() {
    let image = rtti_fixture::msvc_image(rtti_fixture::Width::X86);
    let pe = PeImage::load(&image.file).unwrap();
    let info = rtti::recover_types(&pe, None).unwrap();
    let note = info.diagnostics.by_code("PE0048");
    assert_eq!(note.len(), 1, "{}", info.diagnostics);
    assert!(note[0].message.contains("x64-only"));
}
