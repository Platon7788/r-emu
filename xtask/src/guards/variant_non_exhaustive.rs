//! Every variant with named fields of the process snapshot's public enums is
//! `#[non_exhaustive]` itself, not only its enum.
//!
//! An enum's own `#[non_exhaustive]` lets rdex add variants; it does not stop
//! a consumer from building a variant with named fields, or from matching it
//! without `..`, so adding a field to such a variant later is a break. Task
//! R38 was held to this the day before task ARCH-AUDIT-2a1 repeated the
//! defect on 2a1's new enums (review 2a1 A I4). Tuple variants are exempt:
//! `Origin::FileInitial(InitialKind::Writable)` and its kind are built by
//! consumers to compare with `==`, which a non-exhaustive tuple variant
//! forbids, and their one field is the whole of what they say.

#![cfg(test)]

use crate::util::workspace_root;

/// The files whose every public enum is held: 2a1's, and task R21's probe
/// (its design makes every struct and struct variant `#[non_exhaustive]`).
const WHOLE_FILES: &[&str] = &[
    "rdex/src/process_snapshot.rs",
    "rdex/src/origin.rs",
    "rdex/src/piece_memory.rs",
    "rdex/src/function_probe.rs",
];

/// Variants 2a1 added to older enums elsewhere: `(file, variant)`.
const ADDED_VARIANTS: &[(&str, &str)] = &[
    ("rdex/src/disk_image.rs", "SetAsideByLayout"),
    ("rdex/src/disk_image.rs", "IdentityUndecidable"),
];

/// Every struct-like variant of every `pub enum` in `source`, as
/// `(line, enum, variant, non_exhaustive)`. An enum at any indentation (an
/// inline `mod`'s too) ends at the `}` of its own indentation; a variant sits
/// four spaces in from it and opens its fields with ` {`, at the end of its
/// line or, for a one-line variant, before `}` or `},` on the same line
/// (review 2a1 fix 1 m10).
fn struct_variants(source: &str) -> Vec<(usize, String, String, bool)> {
    let lines: Vec<&str> = source.lines().collect();
    let mut found = Vec::new();
    let mut index = 0;
    while index < lines.len() {
        let line = lines[index];
        let indent = line.len() - line.trim_start().len();
        let Some(rest) = line.trim_start().strip_prefix("pub enum ") else {
            index += 1;
            continue;
        };
        let name: String = rest
            .chars()
            .take_while(|c| c.is_alphanumeric() || *c == '_')
            .collect();
        let close = format!("{}}}", " ".repeat(indent));
        let variant_indent = " ".repeat(indent + 4);
        index += 1;
        while index < lines.len() && lines[index] != close {
            let line = lines[index];
            let variant = line
                .strip_prefix(variant_indent.as_str())
                .filter(|v| v.chars().next().is_some_and(char::is_uppercase))
                .and_then(|v| {
                    let multi_line = v.strip_suffix(" {");
                    let one_line = v
                        .strip_suffix(',')
                        .unwrap_or(v)
                        .strip_suffix('}')
                        .and_then(|v| v.split_once(" { ").map(|(name, _)| name));
                    multi_line.or(one_line)
                })
                .filter(|name| name.chars().all(|c| c.is_alphanumeric() || c == '_'))
                .map(str::to_string);
            if let Some(variant) = variant {
                let mut back = index;
                let mut marked = false;
                while back > 0 {
                    back -= 1;
                    let above = lines[back].trim();
                    if above == "#[non_exhaustive]" {
                        marked = true;
                    }
                    if !(above.starts_with("///") || above.starts_with("#[")) {
                        break;
                    }
                }
                found.push((index + 1, name.clone(), variant, marked));
            }
            index += 1;
        }
    }
    found
}

#[test]
fn every_struct_variant_of_the_snapshots_public_enums_is_non_exhaustive() {
    let workspace = workspace_root();
    let read = |file: &str| {
        std::fs::read_to_string(workspace.join(file))
            .unwrap_or_else(|error| panic!("reading {file}: {error}"))
    };
    let mut held = 0;
    let mut offences = Vec::new();
    for file in WHOLE_FILES {
        for (line, name, variant, marked) in struct_variants(&read(file)) {
            held += 1;
            if !marked {
                offences.push(format!("{file}:{line}: {name}::{variant}"));
            }
        }
    }
    for (file, wanted) in ADDED_VARIANTS {
        let variants = struct_variants(&read(file));
        match variants.iter().find(|(_, _, variant, _)| variant == wanted) {
            Some((line, name, variant, marked)) => {
                held += 1;
                if !marked {
                    offences.push(format!("{file}:{line}: {name}::{variant}"));
                }
            }
            None => offences.push(format!("{file}: no struct variant {wanted} was found")),
        }
    }
    assert!(
        held >= 20,
        "only {held} struct variants were found; a scan that found nothing to hold proves nothing"
    );
    assert!(
        offences.is_empty(),
        "{} struct-like variant(s) of the snapshot's public enums are not #[non_exhaustive] themselves, so a consumer can build or exhaustively match them and a field added later is a break (the R38 ruling, review 2a1 A I4):\n{}",
        offences.len(),
        offences.join("\n")
    );
}

/// Review 2a1 fix 1 m10: a one-line struct variant (rustfmt keeps one when
/// its field has no doc) and an enum inside an inline `mod` are read too.
#[test]
fn a_one_line_struct_variant_and_an_enum_in_an_inline_mod_are_found() {
    let source = "pub enum E {\n    #[non_exhaustive]\n    A { x: u8 },\n    B { y: u8 },\n    C(u8),\n}\nmod inner {\n    pub enum F {\n        D {\n            z: u8,\n        },\n        G { w: u8 },\n    }\n}\n";
    let found = struct_variants(source);
    assert_eq!(
        found,
        vec![
            (3, "E".to_string(), "A".to_string(), true),
            (4, "E".to_string(), "B".to_string(), false),
            (9, "F".to_string(), "D".to_string(), false),
            (12, "F".to_string(), "G".to_string(), false),
        ]
    );
}

#[test]
fn a_struct_variant_without_the_attribute_is_found_and_a_tuple_variant_is_not() {
    let source = "pub enum E {\n    /// Doc.\n    #[non_exhaustive]\n    A {\n        x: u8,\n    },\n    /// Doc.\n    B {\n        y: u8,\n    },\n    C(u8),\n}\n";
    let found = struct_variants(source);
    assert_eq!(
        found,
        vec![
            (4, "E".to_string(), "A".to_string(), true),
            (8, "E".to_string(), "B".to_string(), false),
        ]
    );
}
