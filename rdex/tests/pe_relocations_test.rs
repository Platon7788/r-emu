//! `rdex::pe_relocations` through its public surface, on real DLL files the
//! fixture builder writes — the loader's walk and the loader's arithmetic,
//! as `PeImage::load_at` and `relocation_blocks` / `apply_relocations`
//! expose them. The host's own bytes for the same shapes are compared in
//! `loader_parity_oracle.rs`; this file is what runs on every host.

mod pe_fixture;

use pe_fixture::*;
use rdex::pe_relocations::{IMAGE_REL_BASED_ABSOLUTE as ABSOLUTE, IMAGE_REL_BASED_DIR64 as DIR64};
use rdex::{
    LoadNote, MAX_RELOCATION_BLOCKS, PeImage, RelocationBlock, RelocationKind, apply_relocations,
    relocation_blocks,
};

fn pointer_fixture(blocks: &[RawBlock<'_>], trailing: &[u8]) -> Vec<u8> {
    let mut code = Asm::at(TEXT_RVA);
    code.zero_eax().ret();
    Fixture::x64()
        .section(Section::text(code.finish()))
        .section(Section::rdata(vec![0u8; 8]))
        .section(Section::data(
            (PREFERRED_BASE_64 + u64::from(TEXT_RVA))
                .to_le_bytes()
                .to_vec(),
        ))
        .reloc_blocks_raw(blocks, trailing)
        .build()
}

/// Engine.dll's shape: blocks of `0xa` and `0x12` bytes, no padding, read
/// as `(SizeOfBlock - 8) / 2` entries and named `PE1001` — and applied.
#[test]
fn unaligned_blocks_are_read_by_the_loaders_count_named_and_applied() {
    let file = pointer_fixture(&[(DATA_RVA, 0xa, &[(DIR64, 0)])], &[]);
    let at_base = PeImage::load(&file).unwrap();
    let (blocks, notes) = relocation_blocks(&at_base).unwrap();
    assert_eq!(
        blocks,
        vec![RelocationBlock {
            page_rva: DATA_RVA,
            size_of_block: 0xa,
            entries: vec![(DIR64, 0)],
        }]
    );
    assert_eq!(
        notes,
        vec![LoadNote::UnalignedRelocationBlock {
            page_rva: DATA_RVA,
            size_of_block: 0xa,
        }]
    );
    // At the preferred base the walk above was this test's, not the load's.
    assert_eq!(at_base.relocation_blocks_walked(), 0);
    assert_eq!(
        at_base
            .load_notes()
            .iter()
            .map(LoadNote::code)
            .collect::<Vec<_>>(),
        vec!["PE1003"]
    );

    let moved = PeImage::load_at(&file, PREFERRED_BASE_64 + 0x10_0000).unwrap();
    assert_eq!(moved.relocation_blocks_walked(), 1);
    assert_eq!(
        moved
            .load_notes()
            .iter()
            .map(LoadNote::code)
            .collect::<Vec<_>>(),
        vec!["PE1001"]
    );
    let pointer = u64::from_le_bytes(
        moved
            .image()
            .get(DATA_RVA as usize..DATA_RVA as usize + 8)
            .unwrap()[..]
            .try_into()
            .unwrap(),
    );
    assert_eq!(pointer, PREFERRED_BASE_64 + 0x10_0000 + u64::from(TEXT_RVA));
    assert_eq!(moved.relocations().len(), 1);
    assert_eq!(moved.relocations()[0].kind, RelocationKind::Dir64);
}

/// A zero `SizeOfBlock` is refused by name (the host refuses it, measured),
/// and so is a block that declares more than the directory has left —
/// ntdll's running count would underflow.
#[test]
fn a_zero_or_oversized_block_is_refused_by_name() {
    let file = pointer_fixture(&[(DATA_RVA, 0xa, &[(DIR64, 0)]), (0, 0, &[])], &[0xff; 8]);
    let error = format!(
        "{:#}",
        PeImage::load_at(&file, PREFERRED_BASE_64 + 0x10_0000).unwrap_err()
    );
    assert!(
        error.contains("SizeOfBlock 0x0") && error.contains("offset 0xa"),
        "{error}"
    );
    let image = PeImage::load(&file).expect("not walked at the preferred base");
    let error = relocation_blocks(&image).unwrap_err().to_string();
    assert!(error.contains("SizeOfBlock 0x0"), "{error}");

    let file = pointer_fixture(&[(DATA_RVA, 0x40, &[(DIR64, 0)])], &[]);
    let error = format!(
        "{:#}",
        PeImage::load_at(&file, PREFERRED_BASE_64 + 0x10_0000).unwrap_err()
    );
    assert!(
        error.contains("SizeOfBlock 0x40") && error.contains("would underflow"),
        "{error}"
    );
}

/// `apply_relocations` on a caller's buffer: the public arithmetic, with a
/// type the loader does not apply refused naming `NULL` and a target past
/// the buffer refused naming the size.
#[test]
fn apply_relocations_is_the_loaders_arithmetic_on_any_buffer() {
    let mut image = vec![0u8; 0x20];
    image[0..4].copy_from_slice(&0x1000_1000u32.to_le_bytes());
    let blocks = vec![RelocationBlock {
        page_rva: 0,
        size_of_block: 12,
        entries: vec![(3, 0), (ABSOLUTE, 0)],
    }];
    let notes = apply_relocations(&mut image, &blocks, 0x10_0000, false).unwrap();
    assert!(notes.is_empty());
    assert_eq!(
        u32::from_le_bytes(image[0..4].try_into().unwrap()),
        0x1010_1000
    );
    let blocks = vec![RelocationBlock {
        page_rva: 0,
        size_of_block: 10,
        entries: vec![(7, 0)],
    }];
    let error = apply_relocations(&mut image, &blocks, 1, false)
        .unwrap_err()
        .to_string();
    assert!(
        error.contains("type 7") && error.contains("THUMB_MOV32") && error.contains("NULL"),
        "{error}"
    );
    let blocks = vec![RelocationBlock {
        page_rva: 0,
        size_of_block: 10,
        entries: vec![(DIR64, 0x1c)],
    }];
    let error = apply_relocations(&mut image, &blocks, 1, true)
        .unwrap_err()
        .to_string();
    assert!(error.contains("0x20 bytes"), "{error}");
}

/// The block ceiling is a named constant, and a directory that declares
/// more blocks than it is refused naming the constant rather than walked.
#[test]
fn the_block_ceiling_is_named_in_the_refusal() {
    assert_eq!(MAX_RELOCATION_BLOCKS, 1 << 20);
    // A `.reloc` of MAX + 1 eight-byte empty blocks would be 8 MiB; the
    // ceiling is reached through a directory that *declares* that many
    // bytes over a section that holds zeros — which are zero-sized blocks,
    // refused before the count matters. So the ceiling is exercised on the
    // walker with a hand-built table instead, through the same public
    // function `PeImage` uses.
    struct Table(Vec<u8>);
    impl rdex::pe_relocations::RelocationSource for Table {
        fn image_bytes(&self) -> &[u8] {
            &self.0
        }
        fn relocation_directory(&self) -> Option<(u32, u32)> {
            Some((0, self.0.len() as u32))
        }
    }
    let mut bytes = Vec::with_capacity((MAX_RELOCATION_BLOCKS as usize + 1) * 8);
    for _ in 0..=MAX_RELOCATION_BLOCKS {
        bytes.extend_from_slice(&0x1000u32.to_le_bytes());
        bytes.extend_from_slice(&8u32.to_le_bytes());
    }
    let error = rdex::pe_relocations::relocation_blocks_of(&Table(bytes))
        .unwrap_err()
        .to_string();
    assert!(
        error.contains("MAX_RELOCATION_BLOCKS") && error.contains("1048576"),
        "{error}"
    );
}

// ---------------------------------------------------------------------------
// Mutation survivors of the 2026-09-19 run (rdex/tests/mutants.recorded),
// each killed by name.
// ---------------------------------------------------------------------------

/// A site is outside the image when it ends *past* its last byte, not when
/// it ends on it: an eight-byte DIR64 whose last byte is the image's last
/// byte is applied, and one byte further is refused naming the size.
#[test]
fn a_site_ending_on_the_last_byte_of_the_image_is_applied() {
    let mut image = vec![0u8; 0x20];
    image[0x18..0x20].copy_from_slice(&0x1000_0000_1000u64.to_le_bytes());
    let blocks = vec![RelocationBlock {
        page_rva: 0,
        size_of_block: 10,
        entries: vec![(DIR64, 0x18)],
    }];
    let notes = apply_relocations(&mut image, &blocks, 0x10_0000, true).unwrap();
    assert!(notes.is_empty());
    assert_eq!(
        u64::from_le_bytes(image[0x18..0x20].try_into().unwrap()),
        0x1000_0010_1000
    );

    let blocks = vec![RelocationBlock {
        page_rva: 0,
        size_of_block: 10,
        entries: vec![(DIR64, 0x19)],
    }];
    let error = apply_relocations(&mut image, &blocks, 0x10_0000, true)
        .unwrap_err()
        .to_string();
    assert!(
        error.contains("targets RVA 0x19") && error.contains("0x20 bytes"),
        "{error}"
    );

    // The same rule at the two-byte width: HIGH on the last two bytes.
    let mut image = vec![0u8; 0x20];
    let blocks = vec![RelocationBlock {
        page_rva: 0,
        size_of_block: 10,
        entries: vec![(rdex::pe_relocations::IMAGE_REL_BASED_HIGH, 0x1e)],
    }];
    apply_relocations(&mut image, &blocks, 0x1_0000, false).unwrap();
    assert_eq!(&image[0x1e..0x20], &[1, 0]);
}

/// The names an error message uses for a relocation type, every arm: the
/// six the loader applies and the four numbers whose meaning depends on the
/// machine (named with every meaning rather than one guessed from the
/// image).
#[test]
fn every_relocation_type_is_named() {
    use rdex::pe_relocations::relocation_type_name as name;
    assert_eq!(name(0), "IMAGE_REL_BASED_ABSOLUTE");
    assert_eq!(name(1), "IMAGE_REL_BASED_HIGH");
    assert_eq!(name(2), "IMAGE_REL_BASED_LOW");
    assert_eq!(name(3), "IMAGE_REL_BASED_HIGHLOW");
    assert!(
        name(4).starts_with("IMAGE_REL_BASED_HIGHADJ"),
        "{}",
        name(4)
    );
    assert_eq!(
        name(5),
        "IMAGE_REL_BASED_MIPS_JMPADDR / ARM_MOV32 / RISCV_HIGH20"
    );
    assert_eq!(name(6), "an unnamed type");
    assert_eq!(name(7), "IMAGE_REL_BASED_THUMB_MOV32 / RISCV_LOW12I");
    assert_eq!(
        name(8),
        "IMAGE_REL_BASED_RISCV_LOW12S / LOONGARCH32_MARK_LA"
    );
    assert_eq!(name(9), "IMAGE_REL_BASED_MIPS_JMPADDR16 / IA64_IMM64");
    assert_eq!(name(10), "IMAGE_REL_BASED_DIR64");
    assert_eq!(name(11), "an unnamed type");
    assert_eq!(name(0xffff), "an unnamed type");
}

// ---------------------------------------------------------------------------
// The mutation record for the two parsers this file and pe_exports_test.rs
// cover: `rdex/tests/mutants.recorded`, held to the engine record's rules.
// ---------------------------------------------------------------------------

/// One `file:` block of `rdex/tests/mutants.recorded`.
#[derive(Debug, Default)]
struct RecordedFile {
    path: String,
    measured: bool,
    /// `(generated, caught, missed, unviable, timeout, unmeasured)`.
    counts: Option<(usize, usize, usize, usize, usize, usize)>,
    note: Option<String>,
    /// `(mutant, reason)`.
    survivors: Vec<(String, String)>,
    probes: Vec<(usize, bool, String)>,
}

fn parse_mutation_record(text: &str) -> Vec<RecordedFile> {
    let mut files: Vec<RecordedFile> = Vec::new();
    let mut pending: Option<String> = None;
    for (index, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if let Some(probe) = line.strip_prefix("# R21 M") {
            let (id, evidence) = probe.split_once(':').expect("R21 mutation identity");
            let caught = evidence.matches("; caught by ").count();
            let closed = evidence.matches("; closed by ").count();
            assert_eq!(caught + closed, 1, "one verdict per R21 mutation");
            let (_, rest) = evidence
                .split_once(if caught == 1 {
                    "; caught by "
                } else {
                    "; closed by "
                })
                .unwrap();
            let test = rest.split(';').next().unwrap().trim().to_string();
            files.last_mut().expect("probe before file").probes.push((
                id.parse().expect("mutation number"),
                closed == 1,
                test,
            ));
            continue;
        }
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (key, value) = line
            .split_once(':')
            .unwrap_or_else(|| panic!("line {}: `{line}` is not `key: value`", index + 1));
        let value = value.trim();
        match key {
            "file" => {
                assert!(
                    pending.is_none(),
                    "line {}: a survivor has no reason",
                    index + 1
                );
                files.push(RecordedFile {
                    path: value.to_string(),
                    ..RecordedFile::default()
                });
            }
            "measured" => files.last_mut().expect("measured: before file:").measured = true,
            "counts" => {
                let mut parsed = [None; 6];
                for field in value.split_whitespace() {
                    let (name, number) = field.split_once('=').expect("name=number");
                    let slot = [
                        "generated",
                        "caught",
                        "missed",
                        "unviable",
                        "timeout",
                        "unmeasured",
                    ]
                    .iter()
                    .position(|n| *n == name)
                    .unwrap_or_else(|| panic!("line {}: unknown count `{name}`", index + 1));
                    parsed[slot] = Some(number.parse::<usize>().expect("a count"));
                }
                let [g, c, m, u, t, x] = parsed.map(|n| n.expect("every count present"));
                files.last_mut().expect("counts: before file:").counts = Some((g, c, m, u, t, x));
            }
            "note" => files.last_mut().expect("note: before file:").note = Some(value.to_string()),
            "survivor" => {
                assert!(
                    pending.is_none(),
                    "line {}: a survivor has no reason",
                    index + 1
                );
                pending = Some(value.to_string());
            }
            "reason" => {
                let mutant = pending.take().unwrap_or_else(|| {
                    panic!("line {}: a reason with no survivor before it", index + 1)
                });
                assert!(!value.is_empty(), "line {}: an empty reason", index + 1);
                files
                    .last_mut()
                    .expect("survivor: before file:")
                    .survivors
                    .push((mutant, value.to_string()));
            }
            other => panic!("line {}: unknown key `{other}`", index + 1),
        }
    }
    assert!(pending.is_none(), "the last survivor has no reason");
    files
}

/// `rdex/tests/mutants.recorded` names every file it measures, every count adds
/// up, every survivor carries a reason that is one of the three the engine
/// record allows, and the suite as committed — caught plus the survivors
/// the record says were closed, against the ones still open — is at or
/// above nine in ten per file.
#[test]
fn the_mutation_record_names_every_survivor_and_holds_the_floor() {
    let text = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/mutants.recorded"
    ))
    .expect("rdex/tests/mutants.recorded is checked in");
    let files = parse_mutation_record(&text);
    let paths: Vec<&str> = files.iter().map(|f| f.path.as_str()).collect();
    assert_eq!(
        paths,
        [
            "rdex/src/pe_relocations.rs",
            "rdex/src/pe_exports.rs",
            "rdex/src/minidump_modules/module_set.rs",
            "rdex/src/minidump_modules.rs",
            "rdex/src/objects/mod.rs",
            "rdex/src/objects/prepare.rs",
            "rdex/src/objects/dataflow.rs",
            "rdex/src/objects/dump.rs",
            "rdex/src/wow64_context.rs",
            "rdex/src/minidump_loader.rs",
            "rdex/src/pe_debug.rs",
            "rdex/src/data_map.rs",
            "rdex/src/data_map/references.rs",
            "rdex/src/rtti/code_scan.rs",
            "rdex/src/data_map/certificate.rs",
            "rdex/src/data_map/sources.rs",
            "rdex/src/data_map/dump.rs",
            "rdex/src/data_map/crt.rs",
            "rdex/src/data_map/arbiter.rs",
            "rdex/src/data_map/globals.rs",
            "rdex/src/function_probe/run.rs",
            "rdex/src/function_probe.rs",
            "rdex/src/winapi/probe_assist.rs",
            "rdex/src/winapi/probe_contract.rs",
            "rdex/src/winapi/mod.rs",
            "rdex/src/function_probe/run/contracts.rs",
            "rdex/src/winapi/probe_pop.rs",
            "rdex/src/function_probe/bindings.rs",
        ],
        "the record covers the established parser and data-map sweeps, then the R21 execution-door probes, in this order"
    );
    let mut probe_ids: Vec<usize> = files
        .iter()
        .flat_map(|f| f.probes.iter().map(|(id, _, _)| *id))
        .collect();
    probe_ids.sort_unstable();
    assert_eq!(
        probe_ids,
        (1..=41).collect::<Vec<_>>(),
        "all R21 probes have exactly one recorded verdict"
    );
    let functions = rust_function_names(std::path::Path::new(env!("CARGO_MANIFEST_DIR")));
    for file in &files {
        assert!(file.measured, "{}: no measured: line", file.path);
        let (generated, caught, missed, unviable, timeout, unmeasured) = file
            .counts
            .unwrap_or_else(|| panic!("{}: no counts: line", file.path));
        if !file.probes.is_empty() {
            assert_eq!(
                file.probes.len(),
                generated,
                "{}: one probe line per generated case",
                file.path
            );
            assert_eq!(
                file.probes.iter().filter(|(_, closed, _)| !*closed).count(),
                caught
            );
            assert_eq!(
                file.probes.iter().filter(|(_, closed, _)| *closed).count(),
                missed
            );
            assert_eq!((unviable, timeout, unmeasured), (0, 0, 0));
            for (id, closed, test) in &file.probes {
                assert_eq!(
                    *closed,
                    *id == 35,
                    "M35 has one closed verdict; others have one caught verdict"
                );
                assert!(
                    functions.contains(test),
                    "R21 M{id}: no fn {test} under rdex/"
                );
            }
            for (survivor, _) in &file.survivors {
                let suffix = survivor.strip_prefix(&format!("{}:", file.path)).unwrap();
                let mut fields = suffix.splitn(3, ':');
                assert!(fields.next().unwrap().parse::<usize>().is_ok_and(|n| n > 0));
                assert!(fields.next().unwrap().parse::<usize>().is_ok_and(|n| n > 0));
                assert!(fields.next().is_some());
            }
        }
        assert_eq!(
            generated,
            caught + missed + unviable + timeout + unmeasured,
            "{}: generated must equal caught + missed + unviable + timeout + unmeasured, so no verdict can vanish into another column",
            file.path
        );
        if unmeasured > 0 {
            let note = file.note.as_deref().unwrap_or_default();
            assert!(
                note.contains("provisional"),
                "{}: {unmeasured} mutant(s) have no verdict, so the block needs a dated `note:` saying the floor is provisional",
                file.path
            );
        }
        assert_eq!(
            file.survivors.len(),
            missed,
            "{}: records missed={missed} but names {} survivor(s); the identities are the gate",
            file.path,
            file.survivors.len()
        );
        let mut open = 0usize;
        for (mutant, reason) in &file.survivors {
            assert!(
                mutant.starts_with(&file.path),
                "{}: survivor `{mutant}` is not in this file",
                file.path
            );
            let verdict = ["CLOSED", "NOT A GAP", "A REAL GAP"]
                .iter()
                .find(|v| reason.contains(*v));
            assert!(
                verdict.is_some(),
                "{}: the reason for `{mutant}` must say CLOSED (and by what), NOT A GAP (and why it cannot fail), or A REAL GAP (and the test that should exist)",
                file.path
            );
            if !reason.starts_with("CLOSED") {
                open += 1;
            }
        }
        let effective = caught + (missed - open);
        let ratio = effective as f64 / (effective + open) as f64;
        assert!(
            ratio >= 0.9,
            "{}: {effective} caught (counting closed survivors) against {open} open survivor(s) is {ratio:.3}; the floor is 0.900",
            file.path
        );
        eprintln!(
            "mutation record {}: generated {generated}, caught {caught}, missed {missed} ({open} still open), unviable {unviable}, timeout {timeout}, unmeasured {unmeasured}; raw {:.3}, effective {ratio:.3}",
            file.path,
            caught as f64 / (caught + missed) as f64
        );
    }
}

// Start at the declaration, not an unanchored "fn " in a string or comment.
fn declared_rust_function(line: &str) -> Option<&str> {
    let mut tail = line.trim_start();
    if let Some(rest) = tail.strip_prefix("pub") {
        tail = if let Some(rest) = rest.strip_prefix('(') {
            rest.split_once(')')?.1.trim_start()
        } else {
            rest.strip_prefix(char::is_whitespace)?.trim_start()
        };
    }
    loop {
        if let Some(rest) = ["async ", "unsafe ", "const "]
            .iter()
            .find_map(|p| tail.strip_prefix(p))
        {
            tail = rest.trim_start();
        } else if let Some(rest) = tail.strip_prefix("extern ") {
            tail = rest.trim_start();
            if let Some(rest) = tail.strip_prefix('"') {
                tail = rest.split_once('"')?.1.trim_start();
            }
        } else {
            break;
        }
    }
    let rest = tail.strip_prefix("fn ")?;
    let end = rest
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .unwrap_or(rest.len());
    (end != 0).then_some(&rest[..end])
}

#[test]
fn mutation_catcher_names_must_be_function_declarations() {
    for line in [
        "fn real() {}",
        "  pub(crate) fn real() {}",
        r#"pub unsafe extern "C" fn real() {}"#,
    ] {
        assert_eq!(declared_rust_function(line), Some("real"));
    }
    for line in [
        "// fn fake()",
        "let text = \"fn fake()\";",
        "notfn fake()",
        "let text = \"prefix fn fake()\";",
    ] {
        assert_eq!(declared_rust_function(line), None);
    }
}

fn rust_function_names(root: &std::path::Path) -> std::collections::BTreeSet<String> {
    let mut names = std::collections::BTreeSet::new();
    let mut directories = vec![root.to_path_buf()];
    while let Some(directory) = directories.pop() {
        for entry in std::fs::read_dir(directory).expect("rdex sources") {
            let entry = entry.unwrap();
            let path = entry.path();
            if path.is_dir() {
                if !matches!(entry.file_name().to_str(), Some("target" | ".git")) {
                    directories.push(path);
                }
            } else if path.extension().is_some_and(|ext| ext == "rs") {
                let text = std::fs::read_to_string(path).unwrap();
                for line in text.lines() {
                    if let Some(name) = declared_rust_function(line) {
                        names.insert(name.to_owned());
                    }
                }
            }
        }
    }
    names
}

/// Fix round 1, L5: `VirtualAddress + Offset` above 4 GiB is refused by
/// name, as both loaders refuse the image (measured, `page_rva_wraps`:
/// ERROR_NOACCESS at both widths — the 32-bit loader does not wrap the
/// site onto the DOS header). The first cut wrapped it to RVA 0.
#[test]
fn a_site_above_four_gigabytes_is_refused_not_wrapped() {
    for is_64_bit in [true, false] {
        let mut image = vec![0u8; 0x20];
        let blocks = vec![RelocationBlock {
            page_rva: 0xffff_f001,
            size_of_block: 10,
            entries: vec![(DIR64, 0xfff)],
        }];
        let error = apply_relocations(&mut image, &blocks, 0x10_0000, is_64_bit)
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("page 0xfffff001")
                && error.contains("offset 0xfff")
                && error.contains("above 4 GiB"),
            "{error}"
        );
        assert_eq!(image, vec![0u8; 0x20], "nothing was written");
    }
}

/// An `ABSOLUTE` entry touches no memory, so its offset is never checked
/// against the image — `ntdll`'s `case IMAGE_REL_BASED_ABSOLUTE` is empty.
/// One at an offset past the buffer is accepted and writes nothing. (A
/// mutation-run survivor: `width > 0` against `width >= 0` on the bound.)
#[test]
fn an_absolute_entry_past_the_image_is_a_no_op_not_a_refusal() {
    let mut image = vec![0u8; 0x20];
    let blocks = vec![RelocationBlock {
        page_rva: 0,
        size_of_block: 12,
        entries: vec![(ABSOLUTE, 0xff0), (DIR64, 0)],
    }];
    let notes = apply_relocations(&mut image, &blocks, 0x10_0000, true).unwrap();
    assert!(notes.is_empty());
    assert_eq!(
        u64::from_le_bytes(image[0..8].try_into().unwrap()),
        0x10_0000
    );
    assert_eq!(&image[8..], &[0u8; 0x18]);
}

/// `PeImage::load`'s sector rule, on every host (the host's own bytes for
/// the same two files are compared in `loader_parity_oracle.rs`,
/// `raw_size_short_of_a_sector` / `raw_size_truncated_file`): a
/// `SizeOfRawData` of 0x10 over 0x200 bytes of file data maps the whole
/// sector, and the same section with the file cut at its sixteenth byte
/// maps the sixteen and zeros — only the declared bytes are required
/// (fix round 1, B1). Here because this file has the fixture builder.
#[test]
fn a_short_size_of_raw_data_maps_its_sector_as_far_as_the_file_goes() {
    for is_64_bit in [true, false] {
        let fixtures = leniency_fixtures(is_64_bit);
        let whole = fixtures
            .iter()
            .find(|f| f.name == "raw_size_short_of_a_sector")
            .unwrap();
        let image = PeImage::load(&whole.file).unwrap();
        let data = &image
            .image()
            .get(DATA_RVA as usize..DATA_RVA as usize + 0x200)
            .unwrap()[..];
        assert_eq!(
            &data[0x10..0x20],
            &[
                0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e,
                0x1f, 0x20
            ]
        );
        assert_eq!(
            data[0x1ff], 0x00,
            "the fixture's byte pattern wraps at 0x100"
        );
        assert_eq!(data[0x1fe], 0xff);
        assert!(image.load_notes().iter().any(|n| n.code() == "PE1011"));

        let cut = fixtures
            .iter()
            .find(|f| f.name == "raw_size_truncated_file")
            .unwrap();
        let image = PeImage::load(&cut.file).unwrap();
        let data = &image
            .image()
            .get(DATA_RVA as usize..DATA_RVA as usize + 0x200)
            .unwrap()[..];
        assert_eq!(
            &data[0x8..0x10],
            &[0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10]
        );
        assert_eq!(&data[0x10..], &[0u8; 0x1f0], "zero from the file's end");
        assert!(image.load_notes().iter().any(|n| n.code() == "PE1011"));
    }
}

/// A relocation block that runs on into its section's zero fill (task
/// FUZZ-F1 round 1): the entries there are the loader's no-op and are
/// counted in a `PE1015` note rather than listed — except the addend of a
/// `HIGHADJ` that is the last entry the image holds, which is listed, so
/// the image rebased is byte for byte the image the full, flat walk
/// rebases.
#[test]
fn a_block_into_zero_fill_lists_what_the_image_holds_and_rebases_the_same() {
    use rdex::pe_relocations::{RelocationSource, relocation_blocks_of};
    let mut block = Vec::new();
    block.extend_from_slice(&TEXT_RVA.to_le_bytes());
    block.extend_from_slice(&0x808u32.to_le_bytes());
    // 251 zero entries, then a HIGHADJ at `.text+0x10` as the last entry of
    // the 0x200 bytes the file holds; its addend is the first entry of the
    // zero fill.
    block.resize(8 + 2 * 251, 0);
    block.extend_from_slice(&((4u16 << 12) | 0x10).to_le_bytes());
    assert_eq!(block.len(), 0x200);
    let mut reloc = Section::new(
        ".reloc",
        RELOC_RVA,
        IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ,
        block,
    );
    reloc.virtual_size = 0x1000;
    let mut code = vec![0x90u8; 0x100];
    code[0x10..0x12].copy_from_slice(&0x1234u16.to_le_bytes());
    let file = Fixture::x64()
        .section(Section::text(code))
        .section(reloc)
        .directory(DIRECTORY_BASERELOC, RELOC_RVA, 0x808)
        .build();
    let image = PeImage::load(&file).expect("loads");
    let (blocks, notes) = rdex::relocation_blocks(&image).expect("walks");
    assert_eq!(blocks.len(), 1);
    // 252 held entries and the HIGHADJ's addend; (0x800 / 2) - 253 counted.
    assert_eq!(blocks[0].entries.len(), 253);
    assert_eq!(blocks[0].entries[251], (4, 0x10));
    assert_eq!(blocks[0].entries[252], (0, 0));
    assert!(
        notes.contains(&LoadNote::RelocationEntriesInZeroFill {
            page_rva: TEXT_RVA,
            count: 0x400 - 253,
            first_offset: 8 + 2 * 253,
            last_offset: 8 + 2 * 0x3ff,
        }),
        "{notes:?}"
    );
    // The flat walk lists all 0x400, and rebases to the same bytes.
    struct Flat(Vec<u8>);
    impl RelocationSource for Flat {
        fn image_bytes(&self) -> &[u8] {
            &self.0
        }
        fn relocation_directory(&self) -> Option<(u32, u32)> {
            Some((RELOC_RVA, 0x808))
        }
    }
    let flat = Flat(image.image().to_flat());
    let (all, _) = relocation_blocks_of(&flat).expect("the flat walk");
    assert_eq!(all[0].entries.len(), 0x400);
    let moved = image.preferred_base() + 0x1_0000_0000;
    let rebased = PeImage::load_at(&file, moved).expect("rebases");
    let mut by_hand = flat.0.clone();
    rdex::apply_relocations(&mut by_hand, &all, moved - image.preferred_base(), true)
        .expect("the flat apply");
    let at = TEXT_RVA as usize + 0x10;
    assert_eq!(
        rebased.image().get(at..at + 2).unwrap()[..],
        by_hand[at..at + 2],
        "the HIGHADJ site"
    );
}

/// A relocation whose site straddles the end of a section's raw data — its
/// low bytes held, its high bytes in the section's zero fill — is applied
/// whole by the loader, at both widths: `DIR64` on x64, `HIGHLOW` on x86
/// (task FUZZ-F1 fix round 1, M2). The sum carries into the high bytes, so
/// a write that stopped at the raw data's end (the review's injection A)
/// leaves them zero and this reads the wrong pointer.
#[test]
fn a_relocation_straddling_raw_data_into_zero_fill_is_applied_whole() {
    use rdex::pe_relocations::IMAGE_REL_BASED_HIGHLOW as HIGHLOW;
    for (fixture, width, kind, delta) in [
        (Fixture::x64(), 8usize, DIR64, 0x1_0000_0000u64),
        (Fixture::x86(), 4, HIGHLOW, 0x1000_0000),
    ] {
        // `.data`: 0x200 bytes of raw data in a page of mapped extent; the
        // site starts half its width before the raw data's end.
        let site = 0x200 - width / 2;
        let mut data = vec![0x11u8; 0x200];
        // The held half of the value; the other half is zero fill.
        let low: u64 = if width == 8 { 0x4000_1234 } else { 0x1234 };
        data[site..].copy_from_slice(&low.to_le_bytes()[..width / 2]);
        let mut section = Section::data(data);
        section.virtual_size = 0x1000;
        let file = fixture
            .section(Section::text(vec![0xc3]))
            .section(section)
            .reloc_blocks_raw(
                &[(DATA_RVA, 12, &[(kind, site as u16), (ABSOLUTE, 0)])],
                &[],
            )
            .build();
        let image = PeImage::load(&file).expect("loads");
        let at = DATA_RVA as usize + site;
        assert!(
            image
                .image()
                .get(at..at + width)
                .is_some_and(|b| b[width / 2..].iter().all(|&x| x == 0)),
            "width {width}: the site's high half is zero fill before the rebase"
        );
        let moved = image.preferred_base() + delta;
        let rebased = PeImage::load_at(&file, moved).expect("rebases");
        let mut got = [0u8; 8];
        got[..width].copy_from_slice(&rebased.image().get(at..at + width).expect("inside"));
        let want = low.wrapping_add(delta) & if width == 8 { u64::MAX } else { 0xffff_ffff };
        assert_eq!(
            u64::from_le_bytes(got),
            want,
            "width {width}: the relocation at RVA {at:#x}, straddling the raw data's end, was applied as {:#x} rather than {want:#x}",
            u64::from_le_bytes(got)
        );
        assert!(
            rebased.relocations().iter().any(|s| s.rva as usize == at),
            "width {width}: the site is listed"
        );
        // Everything else of the raw data is as the file has it.
        assert!(
            rebased
                .image()
                .get(DATA_RVA as usize..at)
                .is_some_and(|b| b.iter().all(|&x| x == 0x11))
        );
    }
}

/// `PE1015` says where the entries it left out were, and they need not be
/// the block's tail (task FUZZ-F1 fix round 1, M3): a block that runs from
/// `.reloc`'s raw data through its zero fill into the next section's raw
/// data lists the held entries on both sides, and the note names the block
/// offsets of the first and the last entry left out — so a reader knows
/// that `entries[i]` past them is not at `8 + 2i`.
#[test]
fn entries_left_out_mid_block_are_placed_by_their_note() {
    // One block of 0x1200 bytes at RELOC_RVA: its header and 252 entries
    // are `.reloc`'s 0x200 bytes of raw data, 0xe00 bytes of zero fill
    // follow, and the next section's 0x200 bytes hold 256 more entries.
    let mut block = Vec::new();
    block.extend_from_slice(&TEXT_RVA.to_le_bytes());
    block.extend_from_slice(&0x1200u32.to_le_bytes());
    block.resize(0x200, 0);
    let mut reloc = Section::new(
        ".reloc",
        RELOC_RVA,
        IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ,
        block,
    );
    reloc.virtual_size = 0x1000;
    // ABSOLUTE entries with an offset: no-ops, and not zero.
    let after: Vec<u8> = (0..0x100u16).flat_map(|i| (i | 1).to_le_bytes()).collect();
    let next = Section::new(
        ".after",
        RELOC_RVA + 0x1000,
        IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ,
        after,
    );
    let file = Fixture::x64()
        .section(Section::text(vec![0xc3]))
        .section(reloc)
        .section(next)
        .size_of_image(RELOC_RVA + 0x2000)
        .directory(DIRECTORY_BASERELOC, RELOC_RVA, 0x1200)
        .build();
    let image = PeImage::load(&file).expect("loads");
    let (blocks, notes) = rdex::relocation_blocks(&image).expect("walks");
    assert_eq!(blocks.len(), 1);
    let declared = (0x1200 - 8) / 2;
    let left_out = (0x1000 - 0x200) / 2;
    assert_eq!(blocks[0].entries.len(), declared - left_out);
    // The first entry after the gap is listed at index 252, and it is the
    // entry at block offset 0x1000, not at 8 + 2 × 252.
    assert_eq!(blocks[0].entries[252], (0, 1));
    assert_eq!(blocks[0].entries[253], (0, 1));
    assert_eq!(blocks[0].entries[254], (0, 3));
    let note = LoadNote::RelocationEntriesInZeroFill {
        page_rva: TEXT_RVA,
        count: left_out as u32,
        first_offset: 0x200,
        last_offset: 0xffe,
    };
    assert!(notes.contains(&note), "{notes:?}");
    let sentence = note.to_string();
    assert!(
        sentence.contains("from block offset 0x200 to 0xffe"),
        "{sentence}"
    );
}

/// A PE32+ whose `.reloc` raw data is mapped by two sections, `.reloc` and
/// `.rel2`, so the directory, which spans both, decodes each file byte of it
/// twice: 4,092 entries in one block over a file of 0x1600 bytes, whose
/// ceiling is 0xb00 (2,816) entries. Built by hand, as the loader reads it:
/// the one shape a lenient `PeImage` cuts. A `from_mapped_memory*` image
/// cannot: it holds each RVA once, and the ceiling is half the bytes it
/// holds, the directory's own among them (R26 fix round 1, M1).
fn aliased_reloc_image() -> Vec<u8> {
    let base = 0x1_8000_0000u64;
    let mut file = vec![0u8; 0x1600];
    let put16 =
        |file: &mut Vec<u8>, at: usize, v: u16| file[at..at + 2].copy_from_slice(&v.to_le_bytes());
    let put32 =
        |file: &mut Vec<u8>, at: usize, v: u32| file[at..at + 4].copy_from_slice(&v.to_le_bytes());
    file[0..2].copy_from_slice(b"MZ");
    put32(&mut file, 0x3c, 0x40);
    file[0x40..0x44].copy_from_slice(b"PE\0\0");
    put16(&mut file, 0x44, 0x8664);
    put16(&mut file, 0x46, 3);
    put16(&mut file, 0x54, 240);
    put16(&mut file, 0x56, 0x2022);
    let optional = 0x58;
    put16(&mut file, optional, 0x20b);
    file[optional + 24..optional + 32].copy_from_slice(&base.to_le_bytes());
    put32(&mut file, optional + 32, 0x1000);
    put32(&mut file, optional + 36, 0x200);
    put32(&mut file, optional + 56, 0x4000);
    put32(&mut file, optional + 60, 0x400);
    put16(&mut file, optional + 70, 0x40);
    put32(&mut file, optional + 108, 16);
    // IMAGE_DIRECTORY_ENTRY_BASERELOC over both mappings of the raw data.
    put32(&mut file, optional + 112 + 5 * 8, 0x2000);
    put32(&mut file, optional + 112 + 5 * 8 + 4, 0x2000);
    let table = optional + 240;
    for (i, (name, rva, raw_size, pointer, flags)) in [
        (&b".text"[..], 0x1000u32, 0x200u32, 0x400u32, 0x6000_0020u32),
        (&b".reloc"[..], 0x2000, 0x1000, 0x600, 0x4200_0040),
        (&b".rel2"[..], 0x3000, 0x1000, 0x600, 0x4200_0040),
    ]
    .into_iter()
    .enumerate()
    {
        let at = table + 40 * i;
        file[at..at + name.len()].copy_from_slice(name);
        put32(&mut file, at + 8, 0x1000);
        put32(&mut file, at + 12, rva);
        put32(&mut file, at + 16, raw_size);
        put32(&mut file, at + 20, pointer);
        put32(&mut file, at + 36, flags);
    }
    file[0x400] = 0xc3;
    // One block for page 0x1000 of SizeOfBlock 0x2000, its entries DIR64
    // sites across .text. The second mapping repeats the header, which
    // reads there as HIGH 0, ABSOLUTE, LOW 0, ABSOLUTE.
    put32(&mut file, 0x600, 0x1000);
    put32(&mut file, 0x604, 0x2000);
    for (i, at) in (0x608..0x1600).step_by(2).enumerate() {
        put16(&mut file, at, 0xa000 | ((i as u16 * 8) & 0xff8));
    }
    file
}

/// The door-level exactly-once check (R26 fix round 1, M1): a lenient
/// `PeImage` that cuts names the cut once in its public walk's notes, as
/// the last note; a moved lenient load of the same file records it once in
/// `diagnostics()` and not in `load_notes()`; and a function map over the
/// cut image carries the walk's `PE0134` (M3).
#[test]
fn a_lenient_images_cut_is_named_once_by_each_door() {
    use rdex::diagnostics::RELOCATION_SITES_CAPPED;
    use rdex::pe_image::LoadOptions;
    let file = aliased_reloc_image();
    let (image, _) = PeImage::load_with(&file, LoadOptions::lenient()).expect("loads leniently");
    let (blocks, notes) = rdex::pe_relocations::relocation_blocks_typed(&image).expect("walks");
    let listed: usize = blocks.iter().map(|block| block.entries.len()).sum();
    assert_eq!(listed, 0xb00);
    let cuts: Vec<&LoadNote> = notes
        .iter()
        .filter(|note| note.code() == RELOCATION_SITES_CAPPED)
        .collect();
    assert_eq!(
        cuts,
        [&LoadNote::RelocationSitesCapped {
            limit: 0xb00,
            kept: 0xb00,
            omitted: 4092 - 0xb00,
        }]
    );
    assert!(matches!(
        notes.last(),
        Some(LoadNote::RelocationSitesCapped { .. })
    ));
    // A strict load of the same file refuses, and so does its walk.
    assert!(
        PeImage::load(&file)
            .is_ok_and(|strict| rdex::pe_relocations::relocation_blocks_typed(&strict).is_err())
    );

    let (moved, diagnostics) = PeImage::load_with(
        &file,
        LoadOptions::lenient().base(0x2_0000_0000).relocate(true),
    )
    .expect("a moved lenient load applies what it listed");
    assert_eq!(
        diagnostics.by_code(RELOCATION_SITES_CAPPED).len(),
        1,
        "{diagnostics}"
    );
    assert_eq!(
        moved.diagnostics().by_code(RELOCATION_SITES_CAPPED).len(),
        1
    );
    assert!(
        moved
            .load_notes()
            .iter()
            .all(|note| note.code() != RELOCATION_SITES_CAPPED),
        "{:?}",
        moved.load_notes()
    );
    assert!(
        !moved.relocations().is_empty(),
        "the listed entries are applied"
    );

    let map = rdex::function_map::FunctionMap::of(&image, None);
    assert_eq!(
        map.diagnostics().by_code(RELOCATION_SITES_CAPPED).len(),
        1,
        "{}",
        map.diagnostics()
    );
}
