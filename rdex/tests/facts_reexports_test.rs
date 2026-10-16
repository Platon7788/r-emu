//! The items `rdex::facts` gained in version 10 (task FACADE3, VectRE
//! requests R14.5, R15, R17 and R18), each used **only through the facade**,
//! the way VectRE's `vect-image` and `vect-db` will once their fence
//! (`crates/vect-image/tests/rdex_facade_only.rs`) stops them reaching past
//! it: every rdex item below is named `rdex::facts::…`, nothing else.
//!
//! * R18 — the demangler: `any`, `Demangled`, `Flavor`, `DemangleError`.
//! * R17.1 — the base-relocation walk over a dump module's directory bytes
//!   alone, and the same blocks out of a whole image.
//! * R17.2 — type recovery without the function map, its `_with` doors,
//!   `RecoverOptions` and `PeRttiError`.
//! * R15 — `pdata_start`, pinned against the function map's own starts on
//!   a fixture that carries each of its three answers and on shipped x64
//!   images (`parsed_image_corpus`'s, the R1 corpus).
//! * R14.5 — `ImageSource`.
//!
//! # Host requirements
//!
//! The fixture legs run everywhere. The shipped-image legs read `System32`
//! and skip an image the host lacks, except under
//! `RDEX_REQUIRE_FUNCTION_MAP_ORACLE=1` (which `cargo xtask gate` sets),
//! where a missing image is a failure naming it.

mod host_files;
mod parsed_image_corpus;
mod pe_fixture;

use std::collections::HashMap;
use std::ops::Range;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use pe_fixture::{Fixture, RDATA_RVA, Section, TEXT_RVA, build_exception_blob};
use rdex::facts::{
    DemangleError, Demangled, ExportTable, Flavor, FunctionMap, IMAGE_REL_BASED_ABSOLUTE,
    IMAGE_REL_BASED_DIR64, IMAGE_REL_BASED_HIGH, IMAGE_REL_BASED_HIGHADJ, IMAGE_REL_BASED_HIGHLOW,
    IMAGE_REL_BASED_LOW, ImageSource, LoadNote, MAX_PDATA_FILLER_RUN, PdataStart, PeImage,
    PeRttiError, PeRuntimeFunction, RecoverOptions, RelocationBlock, RelocationRefusal,
    RelocationSource, RelocationWalkError, TypeInfo, any, chain_parent, pdata_start,
    probe_from_flag, read_pe_exception_directory_typed, recover_types_from_memory_typed,
    recover_types_from_memory_with, recover_types_typed, recover_types_with, relocation_blocks_of,
    relocation_blocks_of_typed,
};

const REQUIRE: &str = "RDEX_REQUIRE_FUNCTION_MAP_ORACLE";

fn strict() -> bool {
    std::env::var(REQUIRE).as_deref() == Ok("1")
}

/// The bytes of `path`, or a skip — a failure under the strict variable.
fn read(path: &str) -> Option<Vec<u8>> {
    match host_files::read(path) {
        Ok(bytes) => Some(bytes),
        Err(error) => {
            assert!(
                !strict(),
                "{REQUIRE}=1 but this host cannot read {error}; the leg for it did not run, so it verified nothing"
            );
            eprintln!("skipping: {error}");
            None
        }
    }
}

// ===========================================================================
// R18: the demangler
// ===========================================================================

#[test]
fn the_demangler_answers_through_the_facade() {
    // What VectRE's listing demangles: an RTTI type descriptor's name and a
    // vftable's symbol.
    let class: Demangled = any(".?AVFoo@@").expect("an MSVC type descriptor name demangles");
    assert_eq!(class.flavor, Flavor::Msvc);
    assert!(
        class.name.contains("Foo"),
        "the class is named: {}",
        class.name
    );
    let vftable = any("??_7Foo@@6B@").expect("an MSVC vftable symbol demangles");
    assert_eq!(vftable.flavor, Flavor::Msvc);
    assert!(
        vftable.name.contains("Foo") && vftable.name.contains("vftable"),
        "the vftable is named: {}",
        vftable.name
    );
    let itanium = any("_ZN3foo3barEv").expect("an Itanium name demangles");
    assert!(
        matches!(itanium.flavor, Flavor::Itanium | Flavor::Rust),
        "{itanium:?}"
    );
    match any("plain_name") {
        Err(DemangleError::NotMangled { input }) => assert_eq!(input, "plain_name"),
        other => panic!("a name with no mangling prefix is NotMangled, not {other:?}"),
    }
}

// ===========================================================================
// R17.1: the base-relocation walk over the directory's bytes alone
// ===========================================================================

/// A dump module's relocation directory, copied out of captured pages: the
/// directory and nothing else, at offset 0.
struct DirectoryBytes(Vec<u8>);

impl RelocationSource for DirectoryBytes {
    fn image_bytes(&self) -> &[u8] {
        &self.0
    }
    fn relocation_directory(&self) -> Option<(u32, u32)> {
        Some((0, u32::try_from(self.0.len()).expect("a small directory")))
    }
}

/// A whole image, flat, as a relocation source: what a `PeImage` was one of
/// until task FUZZ-F1.
struct FlatImage {
    bytes: Vec<u8>,
    directory: Option<(u32, u32)>,
}

impl RelocationSource for FlatImage {
    fn image_bytes(&self) -> &[u8] {
        &self.bytes
    }
    fn relocation_directory(&self) -> Option<(u32, u32)> {
        self.directory
    }
}

fn block(page_rva: u32, entries: &[(u16, u16)], pad_to: Option<u32>) -> Vec<u8> {
    let natural = 8 + 2 * entries.len() as u32;
    let size = pad_to.unwrap_or(natural);
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&page_rva.to_le_bytes());
    bytes.extend_from_slice(&size.to_le_bytes());
    for &(kind, offset) in entries {
        bytes.extend_from_slice(&((kind << 12) | offset).to_le_bytes());
    }
    bytes
}

#[test]
fn the_relocation_walk_reads_a_directory_handed_in_as_bytes() {
    // Every type the facade names, in two blocks; the second is ten bytes,
    // `Engine.dll`'s shape, which the loader accepts and rdex names.
    let mut directory = block(
        0x1000,
        &[
            (IMAGE_REL_BASED_DIR64, 0x010),
            (IMAGE_REL_BASED_HIGHLOW, 0x020),
            (IMAGE_REL_BASED_HIGH, 0x030),
            (IMAGE_REL_BASED_LOW, 0x040),
            (IMAGE_REL_BASED_HIGHADJ, 0x050),
            (IMAGE_REL_BASED_ABSOLUTE, 0x234), // HIGHADJ's addend entry, raw
            (IMAGE_REL_BASED_ABSOLUTE, 0),
            (IMAGE_REL_BASED_ABSOLUTE, 0),
        ],
        None,
    );
    directory.extend(block(0x2000, &[(IMAGE_REL_BASED_DIR64, 0x008)], None));
    assert_eq!(directory.len(), 24 + 10);

    let (blocks, notes): (Vec<RelocationBlock>, Vec<LoadNote>) =
        relocation_blocks_of(&DirectoryBytes(directory)).expect("the directory walks");
    assert_eq!(blocks.len(), 2);
    assert_eq!((blocks[0].page_rva, blocks[0].size_of_block), (0x1000, 24));
    assert_eq!(
        blocks[0].entries,
        vec![
            (IMAGE_REL_BASED_DIR64, 0x010),
            (IMAGE_REL_BASED_HIGHLOW, 0x020),
            (IMAGE_REL_BASED_HIGH, 0x030),
            (IMAGE_REL_BASED_LOW, 0x040),
            (IMAGE_REL_BASED_HIGHADJ, 0x050),
            (IMAGE_REL_BASED_ABSOLUTE, 0x234),
            (IMAGE_REL_BASED_ABSOLUTE, 0),
            (IMAGE_REL_BASED_ABSOLUTE, 0),
        ],
        "entries are (type, offset) as the file holds them"
    );
    assert_eq!(
        (
            blocks[1].page_rva,
            blocks[1].size_of_block,
            &blocks[1].entries
        ),
        (0x2000, 10, &vec![(IMAGE_REL_BASED_DIR64, 0x008)])
    );
    assert!(
        matches!(
            notes.as_slice(),
            [LoadNote::UnalignedRelocationBlock {
                page_rva: 0x2000,
                size_of_block: 10,
                ..
            }]
        ),
        "the ten-byte block is accepted and named: {notes:?}"
    );

    // The loader's refusals hold on bytes too: a block below its own header.
    let short = block(0x1000, &[], Some(4));
    assert!(relocation_blocks_of(&DirectoryBytes(short)).is_err());
}

/// VectRE's `vect-image/src/relocs.rs`
/// `a_broken_block_is_refused_but_what_came_before_it_is_kept`, through the
/// facade alone (task FACADE3 fix round 1, review I1): one good `HIGHLOW`
/// block, then an 8-byte header whose `SizeOfBlock` is 4. The block in front
/// of the break is kept and the refusal is named, by type and by sentence;
/// the `anyhow` door still refuses the chain whole.
#[test]
fn a_broken_block_is_refused_but_what_came_before_it_is_kept() {
    let mut directory = block(0x2000, &[(IMAGE_REL_BASED_HIGHLOW, 0x10)], None);
    directory.extend(0x3000u32.to_le_bytes());
    directory.extend(4u32.to_le_bytes()); // SizeOfBlock below its own header
    let source = DirectoryBytes(directory);

    let error: RelocationWalkError =
        relocation_blocks_of_typed(&source).expect_err("the chain is refused");
    assert!(error.reason.contains("SizeOfBlock"), "{error}");
    assert_eq!(error.to_string(), error.reason);
    assert_eq!((error.block_index, error.offset), (1, 10));
    assert!(
        matches!(
            error.refusal,
            RelocationRefusal::BlockBelowHeader {
                page_rva: 0x3000,
                size_of_block: 4,
                ..
            }
        ),
        "{:?}",
        error.refusal
    );
    assert_eq!(error.blocks.len(), 1, "the good block is kept");
    let kept = &error.blocks[0];
    assert_eq!(
        (kept.page_rva, kept.size_of_block, &kept.entries),
        (0x2000, 10, &vec![(IMAGE_REL_BASED_HIGHLOW, 0x10)])
    );
    // What VectRE reads off it: base + page + offset per HIGHLOW entry.
    let base = 0x1000_0000u64;
    let sites: Vec<u64> = error
        .blocks
        .iter()
        .flat_map(|b| {
            b.entries
                .iter()
                .filter(|(kind, _)| *kind == IMAGE_REL_BASED_HIGHLOW)
                .map(move |(_, offset)| base + u64::from(b.page_rva) + u64::from(*offset))
        })
        .collect();
    assert_eq!(sites, vec![0x1000_2010]);
    assert!(
        matches!(
            error.notes.as_slice(),
            [LoadNote::UnalignedRelocationBlock {
                page_rva: 0x2000,
                ..
            }]
        ),
        "the kept ten-byte block's note is kept with it: {:?}",
        error.notes
    );

    // The anyhow door's answer is unchanged: refused whole, the same sentence.
    let whole = relocation_blocks_of(&source).expect_err("refused");
    assert_eq!(whole.to_string(), error.reason);

    // A torn header and no directory, as VectRE's test goes on to check.
    let torn = DirectoryBytes(source.0[..5].to_vec());
    let torn = relocation_blocks_of_typed(&torn).expect_err("a torn header");
    assert!(
        matches!(
            torn.refusal,
            RelocationRefusal::TrailingBytes { remaining: 5, .. }
        ),
        "{:?}",
        torn.refusal
    );
    assert!(torn.blocks.is_empty());
    assert_eq!(
        relocation_blocks_of_typed(&DirectoryBytes(Vec::new())),
        Ok((Vec::new(), Vec::new())),
        "no directory, no blocks"
    );

    // A block longer than the rest: the blocks before it kept too.
    let mut past = block(
        0x2000,
        &[(IMAGE_REL_BASED_DIR64, 0x8), (IMAGE_REL_BASED_ABSOLUTE, 0)],
        None,
    );
    past.extend(block(0x4000, &[], Some(0x40)));
    let past = relocation_blocks_of_typed(&DirectoryBytes(past)).expect_err("refused");
    assert!(
        matches!(
            past.refusal,
            RelocationRefusal::BlockPastDirectory {
                page_rva: 0x4000,
                size_of_block: 0x40,
                remaining: 8,
                ..
            }
        ),
        "{:?}",
        past.refusal
    );
    assert_eq!(
        (past.block_index, past.offset, past.blocks.len()),
        (1, 12, 1)
    );
}

#[test]
fn the_directory_bytes_alone_walk_to_the_blocks_the_whole_image_walks_to() {
    for path in [
        "C:\\Windows\\System32\\ntdll.dll",
        "C:\\Windows\\System32\\combase.dll",
        "C:\\Windows\\SysWOW64\\kernel32.dll",
    ] {
        let Some(file) = read(path) else { continue };
        let image = PeImage::load(&file).expect("a shipped image loads");
        // The whole image's walk: `relocation_blocks` (a `PeImage` is no
        // `RelocationSource` since task FUZZ-F1 — its bytes are not one
        // slice), and the flat image as a source, which is.
        let whole = rdex::relocation_blocks(&image).expect("the image's relocations walk");
        let flat = FlatImage {
            bytes: image.image().to_flat(),
            directory: image.data_directory(5),
        };
        assert_eq!(
            relocation_blocks_of(&flat).expect("the flat image walks"),
            whole,
            "{path}: the flat image's walk is the image's"
        );
        let (rva, size) = flat
            .relocation_directory()
            .expect("a shipped DLL has a relocation directory");
        let copied = flat.image_bytes()[rva as usize..(rva + size) as usize].to_vec();
        let alone = relocation_blocks_of(&DirectoryBytes(copied)).expect("the copy walks");
        assert!(!whole.0.is_empty(), "{path} has relocation blocks");
        assert_eq!(
            alone, whole,
            "{path}: the directory's bytes alone give the image's blocks and notes"
        );
        assert_eq!(
            relocation_blocks_of_typed(&flat).expect("the typed door walks"),
            whole,
            "{path}: the typed door's answer is the anyhow door's"
        );
    }
}

// ===========================================================================
// R17.2: type recovery without the function map
// ===========================================================================

#[test]
fn types_are_recovered_through_the_facade_from_a_file_and_from_memory() {
    let path = "C:\\Windows\\System32\\combase.dll";
    let Some(file) = read(path) else { return };
    let image = PeImage::load(&file).expect("combase loads");

    let typed: TypeInfo = recover_types_typed(&image, None).expect("combase's types recover");
    assert!(
        !typed.classes.is_empty() && !typed.vtables.is_empty(),
        "combase carries MSVC RTTI: {} classes, {} vtables",
        typed.classes.len(),
        typed.vtables.len()
    );
    let with = recover_types_with(&image, None, &RecoverOptions::new())
        .expect("the _with door with default options recovers");
    assert_eq!(with, typed, "the default options are the typed door's");

    let memory = image.as_memory();
    let mapped = recover_types_from_memory_typed(&memory, image.base(), None)
        .expect("combase's types recover from the image as memory");
    assert_eq!(
        (mapped.classes.len(), mapped.vtables.len()),
        (typed.classes.len(), typed.vtables.len()),
        "the image read as memory has the file's classes and vtables"
    );
    let mapped_with =
        recover_types_from_memory_with(&memory, image.base(), None, &RecoverOptions::new())
            .expect("the memory _with door recovers");
    assert_eq!(mapped_with, mapped);

    // The refusal, typed: a probe that has already answered `true`.
    let cancelled =
        RecoverOptions::new().with_cancel(probe_from_flag(Arc::new(AtomicBool::new(true))));
    assert_eq!(
        recover_types_with(&image, None, &cancelled),
        Err(PeRttiError::Cancelled)
    );
    assert_eq!(
        recover_types_from_memory_with(&memory, image.base(), None, &cancelled),
        Err(PeRttiError::Cancelled)
    );
}

// ===========================================================================
// R15: `pdata_start`, the map's rule, pure
// ===========================================================================

#[test]
fn pdata_start_answers_each_shape_as_its_contract_says() {
    const CC: u8 = 0xCC;
    // Chromium x64's shape: four `int3` from a 4-byte-aligned begin to the
    // 16-byte boundary, then code.
    let moved = pdata_start(&[CC, CC, CC, CC, 0xC3], 0x101c, 0x1030, true);
    assert!(
        matches!(
            moved,
            PdataStart::AfterFiller {
                start: 0x1020,
                filler: 4,
                ..
            }
        ),
        "{moved:?}"
    );
    // ntdll's `DbgBreakPoint`: `int3; ret` at a 16-byte boundary.
    assert_eq!(
        pdata_start(&[CC, 0xC3], 0x1040, 0x1042, true),
        PdataStart::AtBegin
    );
    // Filler end to end: `int3` alone, and `int3` then `nop`s.
    assert_eq!(
        pdata_start(&[CC; 8], 0x1060, 0x1068, true),
        PdataStart::AllFiller
    );
    assert_eq!(
        pdata_start(
            &[CC, CC, CC, CC, CC, 0x90, 0x66, 0x90],
            0x1078,
            0x1080,
            true
        ),
        PdataStart::AllFiller
    );
    // Not `int3` first: the table's word.
    assert_eq!(
        pdata_start(&[0x90, 0xC3], 0x101c, 0x1030, true),
        PdataStart::AtBegin
    );
    // Total: nothing held, an empty entry, an entry past what is held.
    assert_eq!(pdata_start(&[], 0x1000, 0x1010, true), PdataStart::AtBegin);
    assert_eq!(
        pdata_start(&[CC], 0x1000, 0x1000, true),
        PdataStart::AllFiller
    );
    assert_eq!(
        pdata_start(&[CC, CC], 0x101e, 0x1030, true),
        PdataStart::AllFiller
    );
    // The window the contract advises: MAX_PDATA_FILLER_RUN + 1 bytes hold
    // any run the rule reads, so a long entry's answer is the whole entry's.
    let mut long = vec![CC; 4];
    long.resize(0x400, 0x48);
    let window = usize::try_from(MAX_PDATA_FILLER_RUN).expect("small") + 1;
    assert_eq!(
        pdata_start(&long[..window], 0x101c, 0x101c + 0x400, true),
        pdata_start(&long, 0x101c, 0x101c + 0x400, true)
    );
    // A window shorter than the entry: the `nop` scan answers "code", so
    // four `int3` then `nop`s the window cannot see to the end of move.
    assert!(matches!(
        pdata_start(&[CC, CC, CC, CC, 0x90, 0x90], 0x101c, 0x1030, true),
        PdataStart::AfterFiller { start: 0x1020, .. }
    ));
}

/// What the map must hold for one primary `.pdata` entry, by
/// [`pdata_start`]'s answer; `Err` names the disagreement.
fn check_entry(
    by_start: &HashMap<u32, Option<Range<u32>>>,
    entry: &PeRuntimeFunction,
    answer: PdataStart,
    chained_to: bool,
) -> Result<(), String> {
    let at = |rva: u32| by_start.get(&rva);
    let extent_start = |rva: u32| at(rva).and_then(|extent| extent.as_ref().map(|e| e.start));
    match answer {
        PdataStart::AtBegin => match extent_start(entry.begin) {
            Some(begin) if begin == entry.begin => Ok(()),
            other => Err(format!(
                "AtBegin, and the map has no function starting at {:#x} with its extent there (extent start {other:x?})",
                entry.begin
            )),
        },
        PdataStart::AfterFiller { start, filler, .. } => {
            if start - entry.begin != filler {
                return Err(format!(
                    "AfterFiller {{ start: {start:#x}, filler: {filler} }} from {:#x}",
                    entry.begin
                ));
            }
            if at(entry.begin).is_some() {
                return Err(format!(
                    "AfterFiller at {start:#x}, and the map still starts a function at the table's begin {:#x}",
                    entry.begin
                ));
            }
            match extent_start(start) {
                Some(begin) if begin == entry.begin => Ok(()),
                other => Err(format!(
                    "AfterFiller at {start:#x}, and the map's function there has extent start {other:x?}, not the table's {:#x}",
                    entry.begin
                )),
            }
        }
        PdataStart::AllFiller => {
            if chained_to || at(entry.begin).is_none() {
                Ok(())
            } else {
                Err(format!(
                    "AllFiller {:#x}..{:#x} with no fragment joined to it, and the map lists a function there",
                    entry.begin, entry.end
                ))
            }
        }
        other => Err(format!("an answer this test does not know: {other:?}")),
    }
}

/// Every primary of `image`'s `.pdata` checked against `map`; the answers
/// counted by kind.
fn pin(name: &str, image: &PeImage, map: &FunctionMap) -> [usize; 3] {
    let flat = image.image().to_flat();
    let table = read_pe_exception_directory_typed(image).expect("the exception directory reads");
    let memory = image.as_memory();
    let mut primary = vec![true; table.len()];
    let mut chained_to = vec![false; table.len()];
    for (index, is_primary) in primary.iter_mut().enumerate() {
        match chain_parent(&table, &memory, image.base(), index) {
            Ok(None) => {}
            Ok(Some(parent)) => {
                *is_primary = false;
                chained_to[parent] = true;
            }
            // A chain rdex refuses: the map joins it by its own walk, and
            // the question here is only the start rule.
            Err(_) => *is_primary = false,
        }
    }
    let by_start: HashMap<u32, Option<Range<u32>>> = map
        .functions()
        .iter()
        .map(|f| (f.start, f.extent.clone()))
        .collect();
    let mut counts = [0usize; 3];
    let mut disagreements = Vec::new();
    for (index, entry) in table.iter().enumerate() {
        if !primary[index] {
            continue;
        }
        let code = &flat[(entry.begin as usize).min(flat.len())..];
        let answer = pdata_start(code, entry.begin, entry.end, image.is_64_bit());
        counts[match answer {
            PdataStart::AtBegin => 0,
            PdataStart::AfterFiller { .. } => 1,
            _ => 2,
        }] += 1;
        if let Err(why) = check_entry(&by_start, entry, answer, chained_to[index]) {
            disagreements.push(format!(
                "{name} entry {index} ({:#x}..{:#x}): {why}",
                entry.begin, entry.end
            ));
        }
    }
    assert!(
        disagreements.is_empty(),
        "{} of {name}'s .pdata primaries disagree with the function map (first 10): {:#?}",
        disagreements.len(),
        &disagreements[..disagreements.len().min(10)]
    );
    counts
}

/// The three answers side by side in one image, as the PAD tests build it:
/// `int3` filler to a boundary then `ret`, `int3; ret` at a boundary, and
/// an entry of `int3` alone.
fn three_shapes_fixture() -> Vec<u8> {
    let mut code = vec![0xCCu8; 0x100];
    code[0x20] = 0xC3; // 0x101c..0x1030 moves to 0x1020
    code[0x41] = 0xC3; // 0x1040..0x1042 stays: `int3; ret`
    // 0x1060..0x1068 is `int3` end to end
    // 0x1078..0x1080 is `int3` x5, `nop`, `66 90`: filler end to end, found
    // by the `nop` scan (review M1: the map's charged path is pinned in debug)
    code[0x7d] = 0x90;
    code[0x7e] = 0x66;
    code[0x7f] = 0x90;
    let mut rdata = vec![0u8; 0x10];
    rdata[0] = 0x01;
    let pdata = build_exception_blob(&[
        (TEXT_RVA + 0x1c, TEXT_RVA + 0x30, RDATA_RVA),
        (TEXT_RVA + 0x40, TEXT_RVA + 0x42, RDATA_RVA),
        (TEXT_RVA + 0x60, TEXT_RVA + 0x68, RDATA_RVA),
        (TEXT_RVA + 0x78, TEXT_RVA + 0x80, RDATA_RVA),
    ]);
    Fixture::x64()
        .section(Section::text(code))
        .section(Section::rdata(rdata))
        .exception_directory(pe_fixture::PDATA_RVA, &pdata)
        .build()
}

#[test]
fn pdata_start_is_the_function_maps_start_on_a_fixture_with_each_answer() {
    let file = three_shapes_fixture();
    let image = PeImage::load(&file).expect("the fixture loads");
    let map = FunctionMap::of(&image, None);
    assert_eq!(
        pin("the three-shapes fixture", &image, &map),
        [1, 1, 2],
        "one entry at begin, one after filler, two filler end to end (int3 alone; int3 then nops)"
    );
}

#[test]
fn pdata_start_is_the_function_maps_start_on_the_shipped_x64_images() {
    let mut totals = [0usize; 3];
    let mut images = 0;
    for &path in parsed_image_corpus::CORPUS {
        let optional = parsed_image_corpus::OPTIONAL
            .iter()
            .any(|name| path.ends_with(name));
        let bytes = match host_files::read(path) {
            Ok(bytes) => bytes,
            Err(error) if (optional && error.is_absent()) || !strict() => {
                eprintln!("skipping: {error}");
                continue;
            }
            Err(error) => panic!(
                "{REQUIRE}=1 but this host cannot read {error}; the leg for it did not run, so it verified nothing"
            ),
        };
        let image = PeImage::load(&bytes).expect("a corpus image loads");
        if !image.is_64_bit() {
            continue;
        }
        let map = FunctionMap::of(&image, None);
        let counts = pin(path, &image, &map);
        eprintln!(
            "{path}: {} at begin, {} after filler, {} all filler",
            counts[0], counts[1], counts[2]
        );
        for (total, count) in totals.iter_mut().zip(counts) {
            *total += count;
        }
        images += 1;
    }
    eprintln!(
        "{images} x64 images: {} at begin, {} after filler, {} all filler",
        totals[0], totals[1], totals[2]
    );
}

/// The largest Chromium image on this host (`msedge.dll` under Edge's or
/// WebView's install directory, or `chrome.dll`), the search
/// `cancel_latency.rs` makes.
fn chromium() -> Option<std::path::PathBuf> {
    let roots = [
        ("C:/Program Files (x86)/Microsoft/EdgeCore", "msedge.dll"),
        (
            "C:/Program Files (x86)/Microsoft/Edge/Application",
            "msedge.dll",
        ),
        (
            "C:/Program Files (x86)/Microsoft/EdgeWebView/Application",
            "msedge.dll",
        ),
        ("C:/Program Files/Google/Chrome/Application", "chrome.dll"),
    ];
    let mut found = Vec::new();
    for (root, file) in roots {
        let Ok(versions) = std::fs::read_dir(root) else {
            continue;
        };
        for version in versions.flatten() {
            let path = version.path().join(file);
            if let Ok(meta) = std::fs::metadata(&path) {
                found.push((meta.len(), path));
            }
        }
    }
    found.into_iter().max().map(|(_, path)| path)
}

/// No `System32` image on the hosts measured so far has a `.pdata` begin in
/// the filler (the leg above counts none); Chromium x64 has hundreds (task
/// PAD: 655 moved, 3 filler end to end). Release builds only, as in
/// `cancel_latency.rs` — the map of a Chromium image takes minutes in a debug
/// build — and a host without Chromium skips it, strict or not: no Chromium
/// is installed by Windows.
#[test]
fn pdata_start_is_the_function_maps_start_on_a_chromium_image() {
    if cfg!(debug_assertions) {
        eprintln!("skipping the Chromium leg: a debug build");
        return;
    }
    let Some(path) = chromium() else {
        eprintln!("skipping the Chromium leg: this host has no msedge.dll or chrome.dll");
        return;
    };
    let bytes = crate::host_files::read_or_panic(&path);
    let image = PeImage::load(&bytes).expect("the Chromium image loads");
    let map = FunctionMap::of(&image, None);
    let counts = pin(&path.display().to_string(), &image, &map);
    eprintln!(
        "{}: {} at begin, {} after filler, {} all filler",
        path.display(),
        counts[0],
        counts[1],
        counts[2]
    );
    assert!(
        counts[1] > 0,
        "a Chromium x64 image has .pdata begins in the filler; none here means the leg measured nothing"
    );
}

// ===========================================================================
// R14.5: where a PeImage's bytes came from
// ===========================================================================

/// `LoadNote`'s `PE1004` variant names `ExportTable`; the facade carries it
/// (review M4), so a match on a note can name the table.
#[test]
fn the_export_table_a_note_names_is_in_the_facade() {
    let tables = [
        ExportTable::Functions,
        ExportTable::Names,
        ExportTable::NameOrdinals,
    ];
    let fields: Vec<&str> = tables.iter().map(|table| table.field()).collect();
    assert_eq!(
        fields,
        [
            "AddressOfFunctions",
            "AddressOfNames",
            "AddressOfNameOrdinals"
        ]
    );
}

#[test]
fn an_images_source_is_named_through_the_facade() {
    let image = PeImage::load(&three_shapes_fixture()).expect("the fixture loads");
    assert_eq!(image.source(), ImageSource::File);
    let tagged = image.with_source(ImageSource::Dump);
    assert_eq!(tagged.source(), ImageSource::Dump);
    let named = match tagged.source() {
        ImageSource::File => "file",
        ImageSource::Dump => "dump",
        ImageSource::Disk => "disk",
        ImageSource::Mapped => "mapped",
        _ => "a source added later",
    };
    assert_eq!(named, "dump");
}

// ===========================================================================
// R38.4 (FACTS 22): type recovery's whole vocabulary, through the facade
// ===========================================================================

/// Every type of `rtti`'s answer is named `rdex::facts::…` (task R38.4, the
/// owner's ruling of 2026-10-16: all of them, not the two VectRE asked for),
/// each bound to the field it is the type of, so a type that leaves the
/// facade, or a field that changes type, does not compile here. Since fix
/// round 1 that includes `RttiObject`, type recovery's own: the data map's
/// enum of that name was `RttiKind` again, and is gone (the M1 ruling).
#[test]
fn every_type_recovery_type_is_named_through_the_facade() {
    use rdex::facts::{
        Abi, BaseOffset, BaseRef, Class, ClassHierarchy, HierarchyStatus, ItaniumHeader,
        MsvcHeader, PathSearchCap, PathSearchTruncated, RttiKind, RttilessVTable, RustHeader, Slot,
        SlotKind, SymbolSource, TypeDescriptor, TypeDescriptorId, TypeKind, VTable, VTableEnd,
        VTableHeader, VTableKind, VptrWrite, Vtt,
    };
    let Some(file) = read("C:\\Windows\\System32\\combase.dll") else {
        return;
    };
    let image = PeImage::load(&file).expect("combase loads");
    let info: TypeInfo = recover_types_typed(&image, None).expect("combase's types recover");

    let abis: &[Abi] = &info.abi_seen;
    assert!(!abis.is_empty());
    let hierarchy: &ClassHierarchy = &info.hierarchy;
    let mut bases = 0usize;
    for class in &info.classes {
        let class: &Class = class;
        let _: TypeDescriptorId = class.type_descriptor;
        let _: &HierarchyStatus = &class.hierarchy_status;
        for base in &class.bases {
            let base: &BaseRef = base;
            let _: &BaseOffset = &base.offset;
            bases += 1;
        }
        for object in &class.rtti_objects {
            let _: RttiKind = object.kind;
        }
        // The path search's refusal type, named by the signature it is in.
        let searched: Result<Vec<Vec<BaseRef>>, PathSearchTruncated> =
            hierarchy.try_paths_to(class.id, class.id);
        if let Err(truncated) = searched {
            let _: &PathSearchCap = &truncated.cap;
        }
    }
    assert!(
        !info.classes.is_empty(),
        "combase carries MSVC RTTI ({bases} base entries)"
    );
    for descriptor in &info.type_descriptors {
        let descriptor: &TypeDescriptor = descriptor;
        let _: &TypeKind = &descriptor.kind;
    }
    let mut ended = 0usize;
    for vtable in &info.vtables {
        let vtable: &VTable = vtable;
        let _: &VTableKind = &vtable.kind;
        let _: &SymbolSource = &vtable.symbol_source;
        match &vtable.header {
            VTableHeader::Msvc(header) => {
                let _: &MsvcHeader = header;
            }
            VTableHeader::Itanium(header) => {
                let _: &ItaniumHeader = header;
            }
            VTableHeader::Rust(header) => {
                let _: &RustHeader = header;
            }
            _ => {}
        }
        for slot in &vtable.slots {
            let slot: &Slot = slot;
            let _: &SlotKind = &slot.kind;
        }
        let end: &VTableEnd = &vtable.ended_by;
        if matches!(
            end,
            VTableEnd::NextHeader { .. } | VTableEnd::NotCode { .. }
        ) {
            ended += 1;
        }
    }
    assert!(
        ended > 0,
        "combase's vftables end at a header or at a word that is not code"
    );
    for rttiless in &info.rttiless {
        let rttiless: &RttilessVTable = rttiless;
        let _: &VTableEnd = &rttiless.ended_by;
        for write in &rttiless.writes {
            let _: &VptrWrite = write;
        }
    }
    for vtt in &info.vtts {
        let _: &Vtt = vtt;
    }
}

/// Task R38 fix round 1, review I3: every variant **that carries fields**
/// of every enum `rdex::facts` re-exports from `crate::rtti` is
/// `#[non_exhaustive]` itself. The enum-level attribute lets a variant be
/// added; it does not let a field be added to one, because a consumer can
/// still build `BaseOffset::Fixed(0)` or match `VTableEnd::NotCode { at,
/// value }` without `..`. Read from the sources: `facts.rs`'s `pub use
/// crate::rtti::…` lines, and each enum's body in `rtti/mod.rs`.
///
/// `PeRttiError`, the refusal, is held to it too (the controller's ruling
/// of fix round 1, the same declared break). One exception, accepted by the
/// same ruling: `VTableHeader`'s three tuple variants. Each one's single
/// payload is a `#[non_exhaustive]` struct (`MsvcHeader`, `ItaniumHeader`,
/// `RustHeader`), so a field grows there without a break, and a
/// non-exhaustive tuple variant could be matched outside rdex only as
/// `Msvc { 0: header, .. }`.
#[test]
fn every_field_carrying_variant_of_an_exported_rtti_enum_is_non_exhaustive() {
    let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let facts = std::fs::read_to_string(src.join("facts.rs")).unwrap();
    let rtti = std::fs::read_to_string(src.join("rtti/mod.rs")).unwrap();
    // The names re-exported from crate::rtti, single or braced.
    let mut exported = Vec::new();
    for (at, _) in facts.match_indices("pub use crate::rtti::") {
        let rest = &facts[at + "pub use crate::rtti::".len()..];
        let list = rest.split(';').next().unwrap();
        let list = list.trim().trim_start_matches('{').trim_end_matches('}');
        exported.extend(
            list.split(',')
                .map(|n| n.trim().to_string())
                .filter(|n| !n.is_empty()),
        );
    }
    assert!(exported.len() >= 26, "{exported:?}");
    // Nor `VTableHeader`'s three tuple variants: each one's one payload is a
    // `#[non_exhaustive]` struct (`MsvcHeader`, `ItaniumHeader`,
    // `RustHeader`), so a field grows there without a break, and a
    // non-exhaustive tuple variant could be matched outside rdex only as
    // `Msvc { 0: header, .. }`.
    exported.retain(|name| name != "VTableHeader");
    // Every source file of `rtti`, so an exported name is found where it is
    // defined, enum or not.
    let mut sources = rtti.clone();
    let mut stack = vec![src.join("rtti")];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                stack.push(path);
            } else if path.extension().is_some_and(|e| e == "rs")
                && path
                    .file_name()
                    .is_some_and(|n| n != "mod.rs" || dir != src.join("rtti"))
            {
                sources.push('\n');
                sources.push_str(&std::fs::read_to_string(&path).unwrap());
            }
        }
    }
    let lines: Vec<&str> = sources.lines().collect();
    // A name that is defined as something other than an enum: a struct, a
    // function, a constant, a type alias, or a trait.
    let defined_otherwise = |name: &str| {
        lines.iter().any(|l| {
            let l = l.trim();
            [
                "pub struct ",
                "pub fn ",
                "pub const ",
                "pub type ",
                "pub trait ",
            ]
            .iter()
            .any(|kw| {
                l.strip_prefix(kw).is_some_and(|rest| {
                    rest.strip_prefix(name)
                        .is_some_and(|after| after.starts_with([' ', '(', '{', '<', ':', ';']))
                })
            })
        })
    };
    // Re-exported by `rtti` from a module of its own, not defined in it:
    // `ClassId` and `VTableId` are `evidence`'s (task ARCH-AUDIT-1), both
    // `pub u32` index newtypes, no enum among them.
    const REEXPORTED_INTO_RTTI: &[&str] = &["ClassId", "VTableId"];
    let mut enums: Vec<&str> = Vec::new();
    let mut unseen: Vec<&str> = Vec::new();
    let mut checked = 0;
    let mut missing = Vec::new();
    for name in &exported {
        let header = format!("pub enum {name} {{");
        let Some(start) = lines.iter().position(|l| l.trim() == header) else {
            if !defined_otherwise(name) && !REEXPORTED_INTO_RTTI.contains(&name.as_str()) {
                unseen.push(name);
            }
            continue;
        };
        enums.push(name);
        let mut depth = 0i32;
        for i in start..lines.len() {
            let line = lines[i].trim();
            if depth == 1 && !line.starts_with("///") && !line.starts_with('#') {
                let variant = line
                    .split(|c: char| !(c.is_alphanumeric() || c == '_'))
                    .next()
                    .unwrap_or("");
                let carries = line.contains('{') || line.contains('(');
                if !variant.is_empty() && carries {
                    checked += 1;
                    let marked = lines[..i]
                        .iter()
                        .rev()
                        .map(|l| l.trim())
                        .take_while(|l| l.starts_with("///") || l.starts_with('#'))
                        .any(|l| l == "#[non_exhaustive]");
                    if !marked {
                        missing.push(format!("{name}::{variant}"));
                    }
                }
            }
            depth += line.matches('{').count() as i32 - line.matches('}').count() as i32;
            if depth == 0 && i > start {
                break;
            }
        }
    }
    // The names the scan could neither read as an enum nor find defined as
    // anything else: an enum it stopped seeing (a generic parameter, a
    // `where` clause, a moved file) is a lost measurement, so the bucket is
    // capped at zero (review of fix round 1, N4).
    assert!(
        unseen.is_empty(),
        "exported rtti names the scan found neither as `pub enum X {{` nor as another item: {unseen:?}"
    );
    // The enums it read, by name: the 11 exported today (VTableHeader set
    // aside above). A new exported enum is added here when it is exported.
    let mut found = enums.clone();
    found.sort_unstable();
    assert_eq!(
        found,
        [
            "Abi",
            "BaseOffset",
            "HierarchyStatus",
            "PathSearchCap",
            "PeRttiError",
            "RttiKind",
            "SlotKind",
            "SymbolSource",
            "TypeKind",
            "VTableEnd",
            "VTableKind",
        ],
        "the exported rtti enums the scan read"
    );
    assert!(
        checked >= 21,
        "checked {checked} field-carrying variants: the scan no longer sees them"
    );
    assert!(
        missing.is_empty(),
        "field-carrying variants of exported rtti enums without #[non_exhaustive]: {missing:?}"
    );
}

/// Task R38 fix round 1, the controller's M1 ruling: the data map's RTTI
/// item kind and type recovery's `RttiObject::kind` are one vocabulary,
/// `RttiKind`, not two enums with a hand mapping between them. Over
/// combase, every `ItemKind::Rtti` item the data map gives at an address
/// type recovery names an RTTI object at is that object's kind, as the same
/// value.
#[test]
fn the_data_maps_rtti_items_and_type_recoverys_rtti_objects_share_one_kind() {
    use rdex::facts::{
        DataItem, DataMapInputs, DataMapOptions, ItemKind, ParsedImage, RttiKind, RttiObject,
        data_map,
    };
    let Some(file) = read("C:\\Windows\\System32\\combase.dll") else {
        return;
    };
    let image = PeImage::load(&file).expect("combase loads");
    let info: TypeInfo = recover_types_typed(&image, None).expect("combase's types recover");
    let mut objects: HashMap<u64, RttiKind> = HashMap::new();
    for class in &info.classes {
        for object in &class.rtti_objects {
            let object: &RttiObject = object;
            objects.insert(object.va, object.kind);
        }
    }
    let map = data_map(
        &ParsedImage::new(&image),
        &DataMapInputs::default(),
        &DataMapOptions::default(),
    )
    .expect("not cancelled");
    fn walk(items: &[DataItem], out: &mut Vec<(u32, RttiKind)>) {
        for item in items {
            if let ItemKind::Rtti(kind) = &item.kind {
                out.push((item.start, *kind));
            }
            walk(&item.children, out);
        }
    }
    let mut items = Vec::new();
    walk(map.items(), &mut items);
    let base = image.base();
    let mut agreed = 0usize;
    for (start, kind) in &items {
        if let Some(object) = objects.get(&(base + u64::from(*start))) {
            assert_eq!(kind, object, "the item at RVA {start:#x}");
            agreed += 1;
        }
    }
    assert!(
        agreed > 0,
        "no data-map RTTI item at an RTTI object's address ({} items, {} objects)",
        items.len(),
        objects.len()
    );
}
