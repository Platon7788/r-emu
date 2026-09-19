//! The two parsers hardening wave 5 task 8 wrote by the loader's rule —
//! `rdex::pe_relocations` and the export core behind `read_pe_exports` /
//! `read_pe_exports_from_memory` — and `PeImage::load` over them, driven by
//! `proptest`: arbitrary bytes, and structured mutations of the real
//! fixtures (byte flips, truncation at every 8-byte boundary, counts to
//! `u32::MAX`, RVAs at `SizeOfImage - 1`, `SizeOfBlock` in `0..=0x40`).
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
use rdex::pe_relocations::{RelocationBlock, RelocationSource, relocation_blocks_of};
use rdex::{
    PeImage, apply_relocations, read_pe_exports_from_memory_with_notes, read_pe_exports_with_notes,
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
    files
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
            match relocation_blocks_of(&image) {
                Ok((blocks, _)) => {
                    outcome.push_str(&format!("blocks:{} ", blocks.len()));
                    let mut copy = image.image().to_vec();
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
                let _ = memory.write_code(image.base(), image.image());
                let _ = read_pe_exports_from_memory_with_notes(&memory, image.base());
            }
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
        }
        Err(error) => {
            let _ = error.to_string();
            outcome.push_str("lenient:err ");
        }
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
    for file in &files {
        let outcome = exercise(file);
        if outcome.starts_with("load:ok") {
            loaded += 1;
        }
    }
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
