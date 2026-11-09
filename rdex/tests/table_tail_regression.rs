//! Pin the open case-label defect and its consumer-visible warning.
#![cfg(all(windows, feature = "pdb-symbols"))]

mod cxx_fixture;

use std::collections::BTreeSet;

use cxx_fixture::Target;
use pdb::FallibleIterator;
use rdex::{
    PeImage,
    function_map::{FunctionMap, FunctionMapOptions},
};

#[test]
fn cut_dispatch_case_labels_are_declared_and_pinned() {
    let fixture = cxx_fixture::build(
        "table_tail_cut.cpp",
        Target::CLANG_CL_X86.optimized().with_flags(
            &["/guard:cf-", "/GS-"],
            &[
                "/GUARD:NO",
                "/NOENTRY",
                "/NODEFAULTLIB",
                "/OPT:NOREF",
                "/OPT:NOICF",
            ],
        ),
    )
    .unwrap();
    let image = PeImage::load(&fixture.bytes()).unwrap();
    let mut pdb =
        pdb::PDB::open(std::fs::File::open(fixture.pdb.as_ref().unwrap()).unwrap()).unwrap();
    let address_map = pdb.address_map().unwrap();
    let mut truth = BTreeSet::new();
    let mut collect = |mut symbols: pdb::SymbolIter<'_>| {
        while let Some(symbol) = symbols.next().unwrap() {
            if let Ok(pdb::SymbolData::Procedure(proc)) = symbol.parse()
                && let Some(rva) = proc.offset.to_rva(&address_map)
            {
                truth.insert(rva.0);
            }
        }
    };
    collect(pdb.global_symbols().unwrap().iter());
    let debug = pdb.debug_information().unwrap();
    let mut modules = debug.modules().unwrap();
    while let Some(module) = modules.next().unwrap() {
        if let Some(info) = pdb.module_info(&module).unwrap() {
            collect(info.symbols().unwrap());
        }
    }
    assert_eq!(
        truth.len(),
        1105,
        "the source defines 1104 leaves and one switch"
    );
    let map = FunctionMap::of_with(
        &image,
        None,
        &FunctionMapOptions::new().with_x86_discovery_trace(),
    )
    .unwrap();
    let found: BTreeSet<_> = map
        .functions()
        .iter()
        .map(|function| function.start)
        .collect();
    let false_starts = found.difference(&truth).count();
    let missing = truth.difference(&found).count();
    eprintln!(
        "table tail: truth={} found={} false={false_starts} missing={missing}",
        truth.len(),
        found.len()
    );
    assert_eq!(
        false_starts, 80,
        "a fall in the false count is an improvement to re-pin; a rise is a regression"
    );
    assert_eq!(
        found.intersection(&truth).count(),
        81,
        "retain the switch and all 80 previously recovered real callees"
    );
    assert_eq!(missing, 1024);
    let diagnostic = map
        .diagnostics()
        .iter()
        .find(|d| d.code == "PE0377")
        .expect("accepted relocated case labels must carry the Degraded diagnostic");
    assert_eq!(diagnostic.severity, rdex::diagnostics::Severity::Degraded);
    assert!(
        diagnostic.message.contains("80 start(s)"),
        "{:?}",
        diagnostic
    );
}
