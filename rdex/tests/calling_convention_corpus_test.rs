//! The calling-convention witness corpus (`tests/conventions/`), held to its
//! own ground truth.
//!
//! The corpus is seven DLLs built by `tests/conventions/gen.py` from our own
//! generated sources: MinGW-w64 gcc and clang for x86 and x64, Open Watcom for
//! x86, and Free Pascal for x86 and x64. Each DLL exports the same signatures
//! in every convention its toolchain offers. `truth.tsv` says, for every
//! export, the convention, return type and parameter types the source
//! declared. Later checks of what rdex infers about a function's convention
//! (x86-parity B.10) measure against this table.
//!
//! This file checks that the table and the binaries agree, through rdex's own
//! export reader:
//! - every row has its export, under its name or a decoration of it;
//! - where the toolchain decorated the name, the decoration is the one the
//!   row's convention implies, with the right argument-byte count. That is
//!   `_f@N` / `f@N` for stdcall, `@f@N` for fastcall, `f@@N` for vectorcall,
//!   `f_` for watcall, and upper case for pascal and fortran.
//!
//! The bytes in a decoration are computed here from the row's parameter
//! types, so a row whose convention or parameters are wrong fails, not only a
//! missing export.

use rdex::PeImage;
use rdex::pe_exports::read_pe_exports;
use std::collections::HashMap;
use std::path::PathBuf;

fn corpus() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("conventions")
}

struct Row {
    toolchain: String,
    arch: String,
    export: String,
    convention: String,
    params: Vec<String>,
}

fn truth() -> Vec<Row> {
    let text =
        std::fs::read_to_string(corpus().join("truth.tsv")).expect("truth.tsv is checked in");
    text.lines()
        .skip(1)
        .filter(|line| !line.is_empty())
        .map(|line| {
            let fields: Vec<&str> = line.split('\t').collect();
            assert_eq!(fields.len(), 6, "a truth row has six fields: {line}");
            Row {
                toolchain: fields[0].into(),
                arch: fields[1].into(),
                export: fields[2].into(),
                convention: fields[3].into(),
                params: if fields[5] == "-" {
                    Vec::new()
                } else {
                    fields[5].split(',').map(str::to_string).collect()
                },
            }
        })
        .collect()
}

/// The argument bytes a decoration counts: each parameter rounded up to the
/// stack slot.
fn argument_bytes(row: &Row) -> usize {
    let slot: usize = if row.arch == "x64" { 8 } else { 4 };
    row.params
        .iter()
        .map(|param| {
            let size = match param.as_str() {
                "long long" | "double" => 8,
                "..." => 0,
                _ => 4,
            };
            size.max(slot).div_ceil(slot) * slot
        })
        .sum()
}

/// The names the row's convention allows the toolchain to have exported it
/// under.
fn allowed_names(row: &Row) -> Vec<String> {
    let name = &row.export;
    let n = argument_bytes(row);
    let mut names = vec![name.clone()];
    match row.convention.as_str() {
        "stdcall" => {
            names.push(format!("_{name}@{n}"));
            names.push(format!("{name}@{n}"));
        }
        "fastcall" => {
            names.push(format!("@{name}@{n}"));
        }
        "vectorcall" => names.push(format!("{name}@@{n}")),
        "watcall" => names.push(format!("{name}_")),
        "cdecl" => names.push(format!("_{name}")),
        "pascal" | "fortran" => names.push(name.to_uppercase()),
        _ => {}
    }
    names
}

#[test]
fn every_truth_row_has_its_export_under_its_conventions_decoration() {
    let rows = truth();
    assert!(rows.len() >= 300, "the corpus has {} rows", rows.len());
    let mut exports: HashMap<String, Vec<String>> = HashMap::new();
    let mut wrong = Vec::new();
    for row in &rows {
        let dll = format!("{}-{}.dll", row.toolchain, row.arch);
        let names = exports.entry(dll.clone()).or_insert_with(|| {
            let file =
                std::fs::read(corpus().join(&dll)).unwrap_or_else(|error| panic!("{dll}: {error}"));
            let image = PeImage::load(&file).unwrap_or_else(|error| panic!("{dll}: {error:#}"));
            read_pe_exports(&image)
                .unwrap_or_else(|error| panic!("{dll}: {error:#}"))
                .iter()
                .flat_map(|export| export.names().map(str::to_string).collect::<Vec<_>>())
                .collect()
        });
        let allowed = allowed_names(row);
        if !names.iter().any(|exported| allowed.contains(exported)) {
            let near: Vec<&String> = names
                .iter()
                .filter(|exported| exported.to_lowercase().contains(&row.export.to_lowercase()))
                .collect();
            wrong.push(format!(
                "{dll} {} ({}): none of {allowed:?} is exported; nearest {near:?}",
                row.export, row.convention
            ));
        }
    }
    assert!(
        wrong.is_empty(),
        "{} rows disagree:\n{}",
        wrong.len(),
        wrong.join("\n")
    );
}

#[test]
fn the_corpus_covers_every_convention_it_claims_at_each_width() {
    let mut seen: HashMap<(String, String), usize> = HashMap::new();
    for row in truth() {
        *seen.entry((row.arch, row.convention)).or_default() += 1;
    }
    for (arch, convention) in [
        ("x86", "cdecl"),
        ("x86", "stdcall"),
        ("x86", "fastcall"),
        ("x86", "thiscall"),
        ("x86", "vectorcall"),
        ("x86", "regparm3"),
        ("x86", "watcall"),
        ("x86", "pascal"),
        ("x86", "fortran"),
        ("x86", "syscall"),
        ("x86", "register"),
        ("x64", "win64"),
        ("x64", "vectorcall"),
        ("x64", "sysv"),
    ] {
        assert!(
            seen.get(&(arch.into(), convention.into()))
                .copied()
                .unwrap_or(0)
                >= 10,
            "{arch} {convention} has fewer than 10 rows: {seen:?}"
        );
    }
}
