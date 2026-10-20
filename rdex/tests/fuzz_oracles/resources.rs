//! `pe_resources` (task R40): the resource walk and the resource facts —
//! the language counts and the `VS_VERSIONINFO` read — over the fuzzer's
//! bytes, through the byte seam (`resource_facts_from`), held to no panic,
//! a coded refusal, and memory and CPU linear in the input plus the
//! constant the name ceiling allows.
//!
//! The input's first eight bytes are the directory: its RVA and size, each
//! taken modulo the rest's length (plus one for the size), so most inputs
//! name a directory inside the image. The rest is the image, RVA 0 at its
//! first byte; a read past it is refused by the seam (`PE0298`).

use rdex::pe_resources::{
    PeResourceError, Translations, VersionInfoState, resource_facts_from,
    walk_resource_directory_typed,
};

use super::alloc::{Usage, measure};

fn u32_at(bytes: &[u8], at: usize) -> u32 {
    bytes
        .get(at..at + 4)
        .map_or(0, |b| u32::from_le_bytes(b.try_into().expect("four bytes")))
}

/// What the name ceiling (`MAX_RESOURCE_NAME_UNITS`, 1,048,576 units) lets
/// any input cost beyond its length, in bytes: each unit is read (2 bytes),
/// held as a unit (2), and becomes at most 3 bytes of UTF-8 in a leaf's
/// string and the same again in the counts' copy of a type — 10 bytes a
/// unit, twice over for the two walks the oracle makes. A tree's names are
/// not bounded by its size (one 65,535-unit name can be named by every
/// entry), so this is the constant the bound carries for them.
pub const NAME_CEILING_BYTES: usize = 2 * 10 * (1 << 20);

/// The CPU the oracle allows, about ten times the most measured in the
/// replay's debug build over the committed seeds (2026-10-20): 28 ms for
/// the name-ceiling seed, the one input whose cost is the ceiling's
/// constant rather than its length, and every other seed under 1 ms
/// (528-byte inputs, so under 2 us a byte).
pub const RESOURCES_WORK: super::work::Linear = super::work::Linear {
    per_unit: std::time::Duration::from_micros(2),
    base: std::time::Duration::from_millis(300),
};

// ── The seeds: synthetic, built here, written by `bless_the_pe_resources_seeds` ──

fn pad4(bytes: &mut Vec<u8>) {
    while !bytes.len().is_multiple_of(4) {
        bytes.push(0);
    }
}

/// One `VS_VERSIONINFO` block (the layout `VerQueryValueW` reads).
fn block(key: &str, kind: u16, value: &[u8], value_length: u16, children: &[Vec<u8>]) -> Vec<u8> {
    let mut out = vec![0u8; 6];
    for unit in key.encode_utf16().chain([0]) {
        out.extend_from_slice(&unit.to_le_bytes());
    }
    pad4(&mut out);
    out.extend_from_slice(value);
    for child in children {
        pad4(&mut out);
        out.extend_from_slice(child);
    }
    let length = out.len() as u16;
    out[0..2].copy_from_slice(&length.to_le_bytes());
    out[2..4].copy_from_slice(&value_length.to_le_bytes());
    out[4..6].copy_from_slice(&kind.to_le_bytes());
    out
}

fn version_info(translation: Option<&[u8]>) -> Vec<u8> {
    let mut fixed = vec![0u8; 52];
    fixed[0..4].copy_from_slice(&0xFEEF_04BDu32.to_le_bytes());
    let strings = block(
        "StringFileInfo",
        1,
        &[],
        0,
        &[block("040904b0", 1, &[], 0, &[])],
    );
    let mut children = vec![strings];
    if let Some(value) = translation {
        let var = block("Translation", 0, value, value.len() as u16, &[]);
        children.push(block("VarFileInfo", 1, &[], 0, &[var]));
    }
    block("VS_VERSION_INFO", 0, &fixed, 52, &children)
}

/// `[rva, size]` and the image: the oracle's input shape.
fn input(rva: u32, size: u32, image: &[u8]) -> Vec<u8> {
    let mut out = rva.to_le_bytes().to_vec();
    out.extend_from_slice(&size.to_le_bytes());
    out.extend_from_slice(image);
    out
}

/// The name-ceiling seed's leaves and the units of its one type name.
const NAME_SEED_LEAVES: usize = 36;
const NAME_SEED_UNITS: usize = 30_000;

/// The committed seeds, by file name: every refusal shape the unit tests
/// reach that fits in a few kilobytes, a well-formed tree, and the name
/// ceiling (63 KiB, under libFuzzer's 64 KiB `-max_len`).
pub fn seeds() -> Vec<(&'static str, Vec<u8>)> {
    use super::pe_fixture::{ResName, Resource, build_resource_blob};
    let pairs = [0x09u8, 0x04, 0xB0, 0x04, 0x19, 0x04, 0xE3, 0x04];
    let tree = |version: Vec<u8>| {
        build_resource_blob(
            0,
            &[
                Resource::new(ResName::Id(6), ResName::Id(1), 0x0409, b"strings"),
                Resource::new(ResName::Id(6), ResName::Id(1), 0x0419, b"stroki"),
                Resource::new(ResName::Name("CUSTOM"), ResName::Id(7), 0, b"neutral"),
                Resource::new(ResName::Id(16), ResName::Id(1), 0x0409, &version),
            ],
        )
    };
    let whole = |blob: &super::pe_fixture::ResourceBlob| input(0, blob.directory_size, &blob.bytes);
    let good = tree(version_info(Some(&pairs)));
    let mut out = vec![
        ("two_languages_two_translations", whole(&good)),
        ("no_var_file_info", whole(&tree(version_info(None)))),
        (
            "translation_odd_length",
            whole(&tree(version_info(Some(&pairs[..6])))),
        ),
        (
            "cyclic_directory",
            whole(&good.with_first_type_looping_to_the_root()),
        ),
        (
            "entry_past_the_directory",
            whole(&good.with_first_type_pointing_past_the_directory()),
        ),
        (
            "version_data_unreadable",
            whole(&good.with_data_of(3, 0x00FF_0000)),
        ),
    ];
    // A version block cut short of its wLength: the leaf's size lowered.
    let mut short = tree(version_info(Some(&pairs)));
    let (entry, _) = short.placed[3];
    let size = u32::from_le_bytes(
        short.bytes[entry as usize + 4..entry as usize + 8]
            .try_into()
            .unwrap(),
    );
    short.bytes[entry as usize + 4..entry as usize + 8].copy_from_slice(&(size - 8).to_le_bytes());
    out.push(("version_truncated", whole(&short)));
    // A child whose wLength runs past its parent.
    let mut lying = version_info(Some(&pairs));
    // The last child, `VarFileInfo`, is 0x48 bytes: a 32-byte header and
    // key, then its 40-byte `Translation`.
    let child = lying.len() - 0x48;
    lying[child..child + 2].copy_from_slice(&0x0400u16.to_le_bytes());
    out.push(("version_length_lies", whole(&tree(lying))));
    // The name ceiling.
    let mut names = vec![0u8; 0x1000];
    let put = |bytes: &mut Vec<u8>, at: usize, value: u32| {
        bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
    };
    names[12..14].copy_from_slice(&1u16.to_le_bytes());
    put(&mut names, 0x10, 0x8000_1000);
    put(&mut names, 0x14, 0x8000_0018);
    names[0x18 + 14..0x18 + 16].copy_from_slice(&1u16.to_le_bytes());
    put(&mut names, 0x28, 1);
    put(&mut names, 0x2c, 0x8000_0030);
    // 36 leaves under one 30,000-unit type name: 37 times 30,000 units,
    // past the ceiling, in an input under libFuzzer's 64 KiB `-max_len`.
    names[0x30 + 14..0x30 + 16].copy_from_slice(&(NAME_SEED_LEAVES as u16).to_le_bytes());
    for j in 0..NAME_SEED_LEAVES {
        put(&mut names, 0x40 + 8 * j, j as u32);
        put(&mut names, 0x44 + 8 * j, 0x240);
    }
    names.extend_from_slice(&(NAME_SEED_UNITS as u16).to_le_bytes());
    names.extend(std::iter::repeat_n(b'A', 2 * NAME_SEED_UNITS));
    let len = names.len() as u32;
    out.push(("name_ceiling", input(0, len, &names)));
    out
}

/// The directory an input names and the reader over its image.
fn directory_of(input: &[u8]) -> (&[u8], u32, u32) {
    let image = input.get(8..).unwrap_or_default();
    let len = image.len() as u32;
    let rva = u32_at(input, 0) % len.max(1);
    let size = u32_at(input, 4) % len.saturating_add(1).max(1);
    (image, rva, size)
}

fn read_from(image: &[u8]) -> impl Fn(u32, &mut [u8]) -> anyhow::Result<()> + Copy + '_ {
    move |at: u32, buffer: &mut [u8]| {
        let from = at as usize;
        let bytes = image
            .get(from..from.saturating_add(buffer.len()))
            .ok_or_else(|| {
                anyhow::anyhow!("{} bytes at {at:#x} are past the input", buffer.len())
            })?;
        buffer.copy_from_slice(bytes);
        Ok(())
    }
}

/// What `input` reaches, in one word: `tree PE0xxx`, `version PE0xxx`,
/// `listed N`, `NoVarFileInfo`, `NoTranslation` or `absent` — for the
/// replay to hold each seed to the shape it was built for.
pub fn outcome(input: &[u8]) -> String {
    let (image, rva, size) = directory_of(input);
    match resource_facts_from(rva, size, &mut { read_from(image) }) {
        Err(error) => format!("tree {}", error.code()),
        Ok(facts) => match facts.version {
            VersionInfoState::Refused(error) => format!("version {}", error.code()),
            VersionInfoState::Read(info) => match info.translations {
                Translations::Listed { pairs, .. } => format!("listed {}", pairs.len()),
                other => format!("{other:?}"),
            },
            _ => "absent".to_owned(),
        },
    }
}

/// The oracle. `Ok` with the allocator's account; `Err` naming what broke.
pub fn resources(input: &[u8]) -> Result<Usage, String> {
    super::alloc::assert_installed("pe_resources");
    let (image, rva, size) = directory_of(input);
    let read = read_from(image);
    let ((outcome, usage), cpu) = super::work::timed(|| {
        measure(|| {
            let walked = walk_resource_directory_typed(rva, size, &mut { read });
            let facts = resource_facts_from(rva, size, &mut { read });
            (walked, facts)
        })
    });
    let (walked, facts) = outcome;
    let code_of = |error: &PeResourceError| -> Result<(), String> {
        let code = error.code();
        let number: u32 = code
            .strip_prefix("PE")
            .and_then(|digits| digits.parse().ok())
            .ok_or_else(|| format!("refused with `{code}`, which is no PE code"))?;
        if !(290..=304).contains(&number) {
            return Err(format!("refused with {code}, outside R40's PE0290..PE0304"));
        }
        if error.to_refusal().code != code {
            return Err(format!("{code}'s Refusal carries another code"));
        }
        Ok(())
    };
    match (&walked, &facts) {
        (Ok(leaves), Ok(facts)) => {
            if facts.leaves as usize != leaves.len() {
                return Err(format!(
                    "the facts count {} leaves and the walk read {}",
                    facts.leaves,
                    leaves.len()
                ));
            }
            // Every leaf is an eight-byte entry inside the directory.
            if leaves.len() as u64 * 8 > u64::from(size) {
                return Err(format!(
                    "{} leaves out of a {size}-byte directory",
                    leaves.len()
                ));
            }
            let mut previous = None;
            let mut sum = 0u64;
            for language in &facts.languages {
                if previous.is_some_and(|p| p >= language.language) {
                    return Err("the languages are not strictly ascending".to_owned());
                }
                previous = Some(language.language);
                let types: u64 = language.types.iter().map(|t| u64::from(t.leaves)).sum();
                if types != u64::from(language.leaves) || language.leaves == 0 {
                    return Err(format!(
                        "language {:#06x} counts {} leaves and its types {types}",
                        language.language, language.leaves
                    ));
                }
                sum += types;
            }
            if sum != u64::from(facts.leaves) {
                return Err(format!(
                    "the languages count {sum} leaves of {}",
                    facts.leaves
                ));
            }
            match &facts.version {
                VersionInfoState::Refused(error) => code_of(error)?,
                VersionInfoState::Read(info) => {
                    if let Translations::Listed { pairs, .. } = &info.translations
                        && pairs.len() * 4 > 0xFFFF
                    {
                        return Err(format!("{} pairs out of a u16-long value", pairs.len()));
                    }
                }
                _ => {}
            }
        }
        (Err(a), Err(b)) => {
            code_of(a)?;
            if a != b {
                return Err(format!(
                    "the walk refused with {} and the facts with {}",
                    a.code(),
                    b.code()
                ));
            }
        }
        (Ok(_), Err(error)) | (Err(error), Ok(_)) => {
            return Err(format!(
                "one door refused ({}: {error}) and the other answered",
                error.code()
            ));
        }
    }
    let n = input.len();
    if usage.peak > 64 * n + NAME_CEILING_BYTES + (1 << 20) {
        return Err(format!(
            "a {n}-byte input held {} bytes at its peak",
            usage.peak
        ));
    }
    if usage.total > 256 * n + 2 * NAME_CEILING_BYTES + (4 << 20) {
        return Err(format!(
            "a {n}-byte input allocated {} bytes in {} allocations",
            usage.total, usage.calls
        ));
    }
    super::work::hold("pe_resources", "input bytes", cpu, n as u64, RESOURCES_WORK)?;
    Ok(usage)
}
