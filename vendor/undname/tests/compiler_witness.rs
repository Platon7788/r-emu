//! rdex (task DEMANGLE-UNDNAME, phase B fix round 2): the compiler witness.
//!
//! Meaning is judged against the compiler that mangled the name, not against
//! dbghelp, which judges spelling only (controller ruling, 2026-09-29).
//! `witness/declarations.cpp` holds C++ declarations, each with its meaning
//! after `//`; `cargo xtask demangle-witness` compiled them with cl.exe and
//! read the manglings back with dumpbin into `witness/cl.tsv`. No compiler
//! is needed here.
//!
//! dbghelp 10.0.28000 disagrees with the compiler on 15 of the first 21: it reads
//! a pointer variable's trailing pointee qualifier (`?p1@@3PEBHEB`, `EB`) as
//! the variable's own (`int const * const p1` for `const int* p1`) and drops
//! the pointer's own (`?p2@@3QEAHEA`, `int * p2` for `int* const p2`), and it
//! drops a pointer's cv on a return value (`f19`, `f20`) and in a template
//! argument (`v21`). The 272 names of DEMANGLE-EVAL's corpus where dbghelp
//! does this (243 variables, 29 others) are named in rdex's gate sample
//! with rdex right.

use undname::{Flags, OutputStyle};

const WITNESS: &str = include_str!("witness/cl.tsv");

fn rows() -> Vec<(&'static str, &'static str, &'static str)> {
    WITNESS
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
        .map(|l| {
            let mut f = l.splitn(3, '\t');
            (f.next().unwrap(), f.next().unwrap(), f.next().unwrap())
        })
        .collect()
}

#[test]
fn every_witnessed_declaration_renders_as_it_was_declared() {
    let rows = rows();
    assert!(
        rows.len() >= 18,
        "only {} witnessed declarations",
        rows.len()
    );
    for (mangled, meaning, declaration) in rows {
        assert_eq!(
            undname::demangle(mangled, Flags::empty()).as_deref(),
            Ok(meaning),
            "`{mangled}`, cl.exe's mangling of `{declaration}`"
        );
    }
}

/// The LLVM style means the same; only its blanks differ.
#[test]
fn the_llvm_style_means_the_same() {
    for (mangled, meaning, _) in rows() {
        let llvm = undname::demangle(mangled, Flags::empty().with_style(OutputStyle::Llvm))
            .unwrap_or_else(|e| panic!("{mangled}: {e}"));
        let squeeze = |s: &str| s.chars().filter(|c| !c.is_whitespace()).collect::<String>();
        assert_eq!(squeeze(&llvm), squeeze(meaning), "{mangled}");
    }
}
