//! The two parsers hardening wave 5 task 8 wrote by the loader's rule —
//! `rdex::pe_relocations` and the export core behind `read_pe_exports` /
//! `read_pe_exports_from_memory` — and `PeImage::load` over them, driven by
//! `proptest`: arbitrary bytes, and structured mutations of the real
//! fixtures (byte flips, truncation at every 8-byte boundary, counts to
//! `u32::MAX`, RVAs at `SizeOfImage - 1`, `SizeOfBlock` in `0..=0x40`).
//! Since wave 6 task 2 (fix round 1, H1) the seed files also carry a load
//! config with every Guard table, a TLS directory and a `.pdata` table, and
//! `exercise` runs the load-config reader and every seed reader over them
//! — that round's `read_pe_load_config` indexed `structure[..4]` on a
//! structure whose `Size` was zero (a truncated file mapped under
//! `MapWhatIsThere` zero-fills it), and the truncation mutation here finds
//! it within the default cases.
//!
//! **Never a panic, only `Ok` or `Err`.** A panic in a parser of hostile
//! input is a denial of service on the consumer's whole process, and it is
//! the one outcome the bounds-and-refusal discipline of these readers exists
//! to rule out; the harness here is `catch_unwind`-free on the parsers'
//! side (a panic *is* the failure) and names the input that produced one.
//! 4096 cases per target; the seed is printed by `proptest` on a failure and
//! can be replayed with `PROPTEST_...` or the regression file it writes.

mod pe_fixture;

use pe_fixture::*;
use proptest::prelude::*;
use rdex::pe_exception::{gs_handler_data_of, read_unwind_info, scope_table_of};
use rdex::pe_load_config::{GuardTable, read_guard_table, read_se_handler_table};
use rdex::pe_relocations::{RelocationBlock, RelocationSource, relocation_blocks_of};
use rdex::pe_seeds::{entry_points_with_diagnostics, scope_seeds, xfg_hash_of};
use rdex::{
    PeImage, apply_relocations, read_pe_exports_from_memory_with_notes, read_pe_exports_with_notes,
    read_pe_load_config,
};
use remu64::Permission;
use remu64::memory::{MemoryTrait as _, OwnedMemory};

const CASES: u32 = 4096;

fn config() -> ProptestConfig {
    ProptestConfig {
        cases: CASES,
        max_shrink_iters: 2000,
        ..ProptestConfig::default()
    }
}

/// A buffer as a relocation source: the whole buffer is the image and the
/// directory is whatever the case says.
struct Buffer {
    bytes: Vec<u8>,
    directory: Option<(u32, u32)>,
}

impl RelocationSource for Buffer {
    fn image_bytes(&self) -> &[u8] {
        &self.bytes
    }
    fn relocation_directory(&self) -> Option<(u32, u32)> {
        self.directory
    }
}

/// Every fixture file this harness mutates, at both widths: the leniency
/// catalogue plus a linker-shaped export fixture.
fn seed_files() -> Vec<Vec<u8>> {
    let mut files: Vec<Vec<u8>> = leniency_fixtures(true)
        .into_iter()
        .chain(leniency_fixtures(false))
        .map(|f| f.file)
        .collect();
    let blob = build_export_blob(
        RDATA_RVA,
        "fixture.dll",
        3,
        &[
            (Some("Alpha"), Exported::Rva(TEXT_RVA)),
            (None, Exported::Rva(TEXT_RVA + 0x10)),
            (Some("Beta"), Exported::Forward("OTHER.dll.RealBeta")),
            (Some("Gamma"), Exported::Forward("OTHER.dll.#7")),
        ],
    );
    let mut code = Asm::at(TEXT_RVA);
    code.zero_eax().ret();
    files.push(
        Fixture::x64()
            .section(Section::text(code.finish()))
            .exports(&blob)
            .build(),
    );
    files.push(seeds_fixture(true));
    files.push(seeds_fixture(false));
    files
}

/// A fixture with every table wave 6 task 2 reads: a load config with the
/// CFG, EH-continuation, address-taken-IAT, long-jump and (PE32) SafeSEH
/// tables, a TLS directory with two callbacks, and a `.pdata` entry whose
/// `UNWIND_INFO` names a handler with a scope table — so the mutations start
/// from a structure the readers accept.
fn seeds_fixture(is_64_bit: bool) -> Vec<u8> {
    let base = if is_64_bit {
        PREFERRED_BASE_64
    } else {
        PREFERRED_BASE_32
    };
    let put = |bytes: &mut [u8], at: usize, width: usize, value: u64| {
        bytes[at..at + width].copy_from_slice(&value.to_le_bytes()[..width]);
    };
    // The structure at the width's full size, the tables after it at stride 5.
    let mut config = vec![0u8; 0x400];
    let size = if is_64_bit { 0x140u32 } else { 0xC0 };
    put(&mut config, 0, 4, u64::from(size));
    let va = |at: u32| base + u64::from(RDATA_RVA + at);
    let table = |bytes: &mut [u8], at: usize, entries: &[u32]| {
        for (index, rva) in entries.iter().enumerate() {
            bytes[at + index * 5..at + index * 5 + 4].copy_from_slice(&rva.to_le_bytes());
        }
    };
    let cf = [TEXT_RVA, TEXT_RVA + 0x10, TEXT_RVA + 0x20];
    let eh = [TEXT_RVA + 0x30];
    let iat = [RDATA_RVA + 0x3F0];
    let lj = [TEXT_RVA + 0x40];
    let seh = [TEXT_RVA + 0x50];
    if is_64_bit {
        put(&mut config, 0x80, 8, va(0x200));
        put(&mut config, 0x88, 8, cf.len() as u64);
        put(&mut config, 0x90, 4, 0x1041_7500);
        put(&mut config, 0xA0, 8, va(0x240));
        put(&mut config, 0xA8, 8, iat.len() as u64);
        put(&mut config, 0xB0, 8, va(0x260));
        put(&mut config, 0xB8, 8, lj.len() as u64);
        put(&mut config, 0x108, 8, va(0x280));
        put(&mut config, 0x110, 8, eh.len() as u64);
    } else {
        put(&mut config, 0x40, 4, va(0x2A0));
        put(&mut config, 0x44, 4, seh.len() as u64);
        put(&mut config, 0x50, 4, va(0x200));
        put(&mut config, 0x54, 4, cf.len() as u64);
        put(&mut config, 0x58, 4, 0x1041_7500);
        put(&mut config, 0x68, 4, va(0x240));
        put(&mut config, 0x6C, 4, iat.len() as u64);
        put(&mut config, 0x70, 4, va(0x260));
        put(&mut config, 0x74, 4, lj.len() as u64);
        put(&mut config, 0xA4, 4, va(0x280));
        put(&mut config, 0xA8, 4, eh.len() as u64);
    }
    table(&mut config, 0x200, &cf);
    table(&mut config, 0x240, &iat);
    table(&mut config, 0x260, &lj);
    table(&mut config, 0x280, &eh);
    for (index, rva) in seh.iter().enumerate() {
        put(&mut config, 0x2A0 + index * 4, 4, u64::from(*rva));
    }
    // `.data`: the TLS directory, its callback array at +0x40, and an
    // UNWIND_INFO (EHANDLER|UHANDLER, handler = TEXT_RVA + 0x60) with a
    // one-record scope table at +0x100.
    let mut data = vec![0u8; 0x200];
    let pointer = if is_64_bit { 8 } else { 4 };
    put(
        &mut data,
        3 * pointer,
        pointer,
        base + u64::from(DATA_RVA) + 0x40,
    );
    put(&mut data, 0x40, pointer, base + u64::from(TEXT_RVA) + 0x10);
    put(
        &mut data,
        0x40 + pointer,
        pointer,
        base + u64::from(TEXT_RVA) + 0x20,
    );
    data[0x100] = (3 << 3) | 1;
    put(&mut data, 0x104, 4, u64::from(TEXT_RVA + 0x60));
    put(&mut data, 0x108, 4, 1);
    for (index, value) in [TEXT_RVA, TEXT_RVA + 0x10, TEXT_RVA + 0x70, TEXT_RVA + 0x08]
        .iter()
        .enumerate()
    {
        put(&mut data, 0x10C + index * 4, 4, u64::from(*value));
    }
    let pdata = build_exception_blob(&[(TEXT_RVA, TEXT_RVA + 0x30, DATA_RVA + 0x100)]);
    let mut fixture = if is_64_bit {
        Fixture::x64()
    } else {
        Fixture::x86()
    };
    fixture.entry_point = TEXT_RVA;
    let mut fixture = fixture
        .section(Section::text(vec![0xC3u8; 0x100]))
        .load_config(&config)
        .section(Section::data(data))
        .directory(9, DATA_RVA, if is_64_bit { 40 } else { 24 });
    if is_64_bit {
        fixture = fixture.exception_directory(PDATA_RVA, &pdata);
    }
    fixture.build()
}

/// One structured mutation of a file.
#[derive(Debug, Clone)]
enum Mutation {
    FlipByte {
        at: usize,
        xor: u8,
    },
    TruncateAtBoundary {
        boundary: usize,
    },
    /// A `u32` at an 4-byte offset set to `u32::MAX` — a count, an RVA, a
    /// size, whichever field it lands on.
    CountToMax {
        at: usize,
    },
    /// A `u32` at a 4-byte offset set to `SizeOfImage - 1`.
    RvaAtEdge {
        at: usize,
    },
    /// The `SizeOfBlock` of the first relocation block set to `0..=0x40`.
    SizeOfBlock {
        value: u32,
    },
}

fn mutation() -> impl Strategy<Value = Mutation> {
    prop_oneof![
        (0usize..0x3000, any::<u8>()).prop_map(|(at, xor)| Mutation::FlipByte { at, xor }),
        (1usize..0x600).prop_map(|boundary| Mutation::TruncateAtBoundary { boundary }),
        (0usize..0xc00).prop_map(|at| Mutation::CountToMax { at }),
        (0usize..0xc00).prop_map(|at| Mutation::RvaAtEdge { at }),
        (0u32..=0x40).prop_map(|value| Mutation::SizeOfBlock { value }),
    ]
}

fn apply(file: &[u8], mutation: &Mutation) -> Vec<u8> {
    let mut bytes = file.to_vec();
    match mutation {
        Mutation::FlipByte { at, xor } => {
            if let Some(byte) = bytes.get_mut(*at) {
                *byte ^= xor;
            }
        }
        Mutation::TruncateAtBoundary { boundary } => {
            bytes.truncate((boundary * 8).min(bytes.len()));
        }
        Mutation::CountToMax { at } => {
            let at = at * 4;
            if at + 4 <= bytes.len() {
                bytes[at..at + 4].copy_from_slice(&u32::MAX.to_le_bytes());
            }
        }
        Mutation::RvaAtEdge { at } => {
            let at = at * 4;
            if at + 4 <= bytes.len() {
                bytes[at..at + 4].copy_from_slice(&(SIZE_OF_IMAGE - 1).to_le_bytes());
            }
        }
        Mutation::SizeOfBlock { value } => {
            // The first block's SizeOfBlock is 4 bytes into the section the
            // relocation directory names; found through the header (which
            // an earlier mutation may have shortened, so every read is
            // bounds-checked — a mutator that panics is not the finding).
            let read32 = |bytes: &[u8], at: usize| -> Option<u32> {
                bytes
                    .get(at..at + 4)
                    .map(|b| u32::from_le_bytes(b.try_into().unwrap()))
            };
            let read16 = |bytes: &[u8], at: usize| -> Option<u16> {
                bytes
                    .get(at..at + 2)
                    .map(|b| u16::from_le_bytes(b.try_into().unwrap()))
            };
            let located = (|| {
                let e_lfanew = read32(&bytes, 0x3c)? as usize;
                let magic = read16(&bytes, e_lfanew + 0x18)?;
                let directory = e_lfanew + 0x18 + if magic == 0x20b { 112 } else { 96 } + 5 * 8;
                let rva = read32(&bytes, directory)?;
                let sections = read16(&bytes, e_lfanew + 6)? as usize;
                let table = e_lfanew + 0x18 + read16(&bytes, e_lfanew + 20)? as usize;
                for index in 0..sections.min(16) {
                    let header = table + index * 40;
                    let va = read32(&bytes, header + 12)?;
                    let raw = read32(&bytes, header + 20)? as usize;
                    if rva != 0 && va == rva && raw + 8 <= bytes.len() {
                        return Some(raw + 4);
                    }
                }
                None
            })();
            if let Some(at) = located {
                bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
            }
        }
    }
    bytes
}

/// Every parser this file guards, run over one file; the return value is
/// what happened, for the printout, and a panic is the failure.
fn exercise(file: &[u8]) -> String {
    let mut outcome = String::new();
    // PeImage::load, at the preferred base and away from it.
    match PeImage::load(file) {
        Ok(image) => {
            outcome.push_str("load:ok ");
            // The relocation walk on the mapped image.
            match rdex::relocation_blocks(&image) {
                Ok((blocks, _)) => {
                    outcome.push_str(&format!("blocks:{} ", blocks.len()));
                    let mut copy = image.image().to_flat();
                    let _ = apply_relocations(&mut copy, &blocks, 0x10_0000, image.is_64_bit());
                }
                Err(_) => outcome.push_str("blocks:err "),
            }
            // Both export readers.
            match read_pe_exports_with_notes(&image) {
                Ok((exports, notes)) => {
                    outcome.push_str(&format!("exports:{}/{} ", exports.len(), notes.len()))
                }
                Err(_) => outcome.push_str("exports:err "),
            }
            // `OwnedMemory::map` asserts a page-aligned address (its own
            // contract, not a parser's); a mutated ImageBase can be anything.
            let mut memory = OwnedMemory::new();
            if image.base().is_multiple_of(0x1000)
                && memory
                    .map(
                        image.base(),
                        image.image().len().next_multiple_of(0x1000),
                        Permission::READ,
                    )
                    .is_ok()
            {
                let _ = memory.write_code(image.base(), &image.image().to_flat());
                let _ = read_pe_exports_from_memory_with_notes(&memory, image.base());
                // Task R2: the import and delay-load cores over guest memory.
                if let Err(error) =
                    rdex::read_pe_imports_from_memory_with_notes_typed(&memory, image.base())
                {
                    let _ = error.to_string();
                }
                let _ = rdex::read_pe_delay_imports_from_memory_typed(&memory, image.base());
            }
            // And over the file's image (the same core since task R2).
            match rdex::read_pe_imports_typed(&image) {
                Ok(imports) => outcome.push_str(&format!("imports:{} ", imports.len())),
                Err(error) => {
                    let _ = error.to_string();
                    outcome.push_str("imports:err ");
                }
            }
            let _ = rdex::read_pe_delay_imports_typed(&image);
        }
        Err(_) => outcome.push_str("load:err "),
    }
    match PeImage::load_at(file, 0x2_0000_0000) {
        Ok(_) => outcome.push_str("moved:ok "),
        Err(_) => outcome.push_str("moved:err "),
    }
    // The lenient load (wave 6 task 1): the dropped-directory and
    // map-what-is-there paths, and the typed readers over what it mapped.
    match PeImage::load_lenient(file) {
        Ok((image, diagnostics)) => {
            outcome.push_str(&format!("lenient:ok/{} ", diagnostics.len()));
            let _ = diagnostics.to_string();
            let _ = rdex::pe_exports::read_pe_exports_typed(&image);
            if let Ok((_, read)) = rdex::pe_exports::read_pe_exports_with_diagnostics(&image) {
                let _ = read.to_string();
            }
            let _ = image.truncated_ranges();
            let _ = rdex::pe_exception::read_pe_exception_directory_typed(&image);
            // Wave 6 task 2: the load config and every seed reader, over the
            // lenient image — which is where a zero-filled load config lives.
            outcome.push_str(&exercise_seed_readers(&image));
        }
        Err(error) => {
            let _ = error.to_string();
            outcome.push_str("lenient:err ");
        }
    }
    // Wave 6 task 12: the CLR header and the metadata reader behind it
    // (a mutated COM descriptor slot points them anywhere), and the function
    // map's managed branch. The managed fixture's own mutation test is
    // `clr_metadata_test.rs::random_mutations_of_the_metadata_never_panic`.
    match rdex::clr_metadata::read_managed_image(file) {
        Ok(Some(_)) => outcome.push_str("managed:ok "),
        Ok(None) => {}
        Err(error) => {
            let _ = error.to_string();
            outcome.push_str("managed:err ");
        }
    }
    let _ = rdex::function_map::FunctionMap::of_managed(file);
    outcome
}

/// The load-config reader and every seed reader of wave 6 task 2 over one
/// loaded image: the Guard tables, the SafeSEH table, the TLS callbacks, the
/// seed list, the XFG hash of every CFG entry, and the scope tables behind
/// every `.pdata` entry (with a resolver that names every handler
/// `__GSHandlerCheck_SEH`, so the GS suffix path runs too).
fn exercise_seed_readers(image: &PeImage) -> String {
    let mut outcome = String::new();
    match read_pe_load_config(image) {
        Ok(Some(config)) => outcome.push_str(&format!("config:{:#x} ", config.size)),
        Ok(None) => outcome.push_str("config:none "),
        Err(_) => outcome.push_str("config:err "),
    }
    for which in [
        GuardTable::CfFunction,
        GuardTable::EhContinuation,
        GuardTable::AddressTakenIatEntry,
        GuardTable::LongJumpTarget,
    ] {
        if let Ok(entries) = read_guard_table(image, which) {
            for entry in entries {
                let _ = xfg_hash_of(image, entry.rva);
            }
        }
    }
    let _ = read_se_handler_table(image);
    let _ = image.tls_callbacks();
    match entry_points_with_diagnostics(image) {
        Ok((seeds, diagnostics)) => {
            outcome.push_str(&format!("seeds:{}/{} ", seeds.len(), diagnostics.len()));
            let _ = diagnostics.to_string();
        }
        Err(_) => outcome.push_str("seeds:err "),
    }
    let memory = image.as_memory();
    let names = |_: u64| Some("__GSHandlerCheck_SEH".to_string());
    if let Ok(table) = rdex::pe_exception::read_pe_exception_directory(image) {
        for entry in table.iter().take(64) {
            if let Ok(info) = read_unwind_info(&memory, image.base(), entry.unwind_info) {
                let _ = scope_table_of(&memory, image.base(), &info, &names);
                let _ = gs_handler_data_of(&memory, image.base(), &info, &names);
            }
        }
    }
    match scope_seeds(image, &names) {
        Ok((seeds, _)) => outcome.push_str(&format!("scopes:{} ", seeds.len())),
        Err(_) => outcome.push_str("scopes:err "),
    }
    outcome.push_str(&exercise_cxx_eh_readers(image));
    outcome
}

/// Wave 6 task 3: the C++ `FuncInfo` readers behind every `.pdata` entry,
/// both versions forced in turn (a resolver that names every handler
/// `__CxxFrameHandler3`, then `__GSHandlerCheck_EH4`, so the v3 and the v4
/// decoders and the GS-wrapped path all run over whatever bytes the
/// mutation left), the code-shape identifier on every handler, and
/// `cxx_seeds` with the combined resolver.
fn exercise_cxx_eh_readers(image: &PeImage) -> String {
    use rdex::pe_cxx_eh::{Layout, cxx_func_info_of, read_func_info3, x86_eh_thunk};
    use rdex::pe_exception::{HandlerKind, identify_handler_by_code};
    use rdex::pe_seeds::cxx_seeds;
    let mut outcome = String::new();
    let memory = image.as_memory();
    let base = image.base();
    let mut decoded = 0usize;
    if let Ok(table) = rdex::pe_exception::read_pe_exception_directory(image) {
        for entry in table.iter().take(64) {
            if let Ok(info) = read_unwind_info(&memory, base, entry.unwind_info) {
                for kind in [
                    HandlerKind::CxxFrameHandler3,
                    HandlerKind::GsHandlerCheckEh4,
                ] {
                    let resolver = |_: u64| Some(kind.clone());
                    if let Ok(Some(_)) =
                        cxx_func_info_of(&memory, base, &info, entry.begin, &resolver)
                    {
                        decoded += 1;
                    }
                }
                if let Some(rva) = info.handler_rva {
                    let _ = identify_handler_by_code(&memory, base, rva);
                }
            }
            let _ = read_func_info3(&memory, base, entry.begin, Layout::X86Absolute);
            let _ = x86_eh_thunk(&memory, base, entry.begin);
        }
    }
    let names = |_: u64| Some("__CxxFrameHandler4".to_string());
    match cxx_seeds(image, &names) {
        Ok((seeds, diagnostics)) => {
            let _ = diagnostics.to_string();
            outcome.push_str(&format!("cxx:{}/{} ", seeds.len(), decoded));
        }
        Err(_) => outcome.push_str("cxx:err "),
    }
    outcome
}

proptest! {
    #![proptest_config(config())]

    /// Arbitrary bytes into every parser.
    #[test]
    fn arbitrary_bytes_never_panic_any_parser(bytes in proptest::collection::vec(any::<u8>(), 0..0x800)) {
        let _ = exercise(&bytes);
        // The walker and the applier on the bytes as a bare buffer too.
        let source = Buffer { bytes: bytes.clone(), directory: Some((0, bytes.len() as u32)) };
        if let Ok((blocks, _)) = relocation_blocks_of(&source) {
            let mut copy = bytes.clone();
            let _ = apply_relocations(&mut copy, &blocks, 0x1_0000, true);
            let _ = apply_relocations(&mut copy, &blocks, u64::MAX, false);
        }
    }

    /// Arbitrary blocks into the applier over a small image.
    #[test]
    fn arbitrary_blocks_never_panic_the_applier(
        blocks in proptest::collection::vec(
            (any::<u32>(), any::<u32>(), proptest::collection::vec((0u16..16, 0u16..0x1000), 0..8)),
            0..4,
        ),
        delta in any::<u64>(),
    ) {
        let blocks: Vec<RelocationBlock> = blocks
            .into_iter()
            .map(|(page_rva, size_of_block, entries)| RelocationBlock { page_rva, size_of_block, entries })
            .collect();
        let mut image = vec![0u8; 0x2000];
        let _ = apply_relocations(&mut image, &blocks, delta, true);
        let _ = apply_relocations(&mut image, &blocks, delta, false);
    }

    /// Structured mutations of the real fixtures.
    #[test]
    fn mutated_fixtures_never_panic_any_parser(
        which in 0usize..64,
        mutations in proptest::collection::vec(mutation(), 1..4),
    ) {
        let files = seed_files();
        let mut file = files[which % files.len()].clone();
        for mutation in &mutations {
            file = apply(&file, mutation);
        }
        let _ = exercise(&file);
    }
}

/// The seed files are what they claim: every one loads, so the mutations
/// start from a parser-accepted file rather than from garbage, and the
/// harness reaches the parsers' interior.
#[test]
fn the_seed_files_load_and_the_harness_reaches_every_parser() {
    let files = seed_files();
    assert!(files.len() >= 30, "{} seed files", files.len());
    let mut loaded = 0;
    let mut seeded = 0;
    for file in &files {
        let outcome = exercise(file);
        if outcome.starts_with("load:ok") {
            loaded += 1;
        }
        if outcome.contains("config:0x")
            && outcome.contains("seeds:")
            && !outcome.contains("seeds:0/")
        {
            seeded += 1;
        }
    }
    assert!(
        seeded >= 2,
        "the two seed-table fixtures must reach the load-config and seed readers with a non-empty answer; {seeded} did"
    );
    assert!(
        loaded >= files.len() - 6,
        "only {loaded} of {} seed files load at their preferred base",
        files.len()
    );
    eprintln!(
        "pe_parsers_never_panic: {} seed files, {loaded} load; {CASES} cases per target over three targets",
        files.len()
    );
}

/// Every truncation of the two seed-table fixtures at every 8-byte boundary,
/// deterministically: the proptest above reaches this shape only by chance
/// (two of 47 seed files, one of five mutations, a cut inside one window),
/// and the H1 panic of wave 6 task 2 — `read_pe_load_config` indexing a
/// zero-`Size` structure that a truncated `.rdata` zero-fills under
/// `MapWhatIsThere` — is exactly a truncation just past a section's raw
/// start. Cheap: about a thousand loads.
#[test]
fn every_truncation_of_the_seed_table_fixtures_never_panics() {
    let mut exercised = 0usize;
    for file in [seeds_fixture(true), seeds_fixture(false)] {
        for boundary in 1..=file.len().div_ceil(8) {
            let cut = (boundary * 8).min(file.len());
            let _ = exercise(&file[..cut]);
            exercised += 1;
        }
    }
    assert!(exercised > 500, "{exercised} truncations exercised");
}
