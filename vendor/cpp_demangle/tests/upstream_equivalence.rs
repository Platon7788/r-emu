//! rdex: the vendored crate renders every name of a real-name corpus as
//! upstream `cpp_demangle` 0.5.1 does (task FUZZ fix round 1, vendor
//! hygiene): the step and visit budgets change no answer a real name gets.
//!
//! The corpus is `upstream_equivalence.names`, a fixed extract of the 7,063
//! distinct `_Z` exports of the DLLs README.md names, pinned by its digest
//! so a changed corpus is a reviewed change. The whole corpus (or any other
//! list, one name per line) is compared with
//! `RDEX_VENDOR_EQUIVALENCE_NAMES=<file> cargo test -p rdex-cpp-demangle --test upstream_equivalence`.

use cpp_demangle::Symbol;
use cpp_demangle_upstream::Symbol as UpstreamSymbol;

const NAMES: &str = include_str!("upstream_equivalence.names");
const NAMES_DIGEST: u64 = 12_368_151_929_484_296_835;

/// FNV-1a, 64 bits: a pin, not a secret.
fn fnv1a(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0xcbf2_9ce4_8422_2325, |h, &b| {
        (h ^ u64::from(b)).wrapping_mul(0x0000_0100_0000_01b3)
    })
}

#[test]
fn every_corpus_name_demangles_as_upstream_does() {
    assert_eq!(
        fnv1a(NAMES.as_bytes()),
        NAMES_DIGEST,
        "upstream_equivalence.names is not the pinned extract"
    );
    let custom = std::env::var("RDEX_VENDOR_EQUIVALENCE_NAMES").ok();
    let text = match &custom {
        Some(path) => std::fs::read_to_string(path).expect("the names file"),
        None => NAMES.to_string(),
    };
    let (mut compared, mut rendered) = (0usize, 0usize);
    let mut differ = Vec::new();
    for name in text.lines().filter(|l| !l.is_empty()) {
        let ours = Symbol::new(name.as_bytes())
            .map_err(|e| e.to_string())
            .and_then(|s| s.demangle().map_err(|e| e.to_string()));
        let theirs = UpstreamSymbol::new(name.as_bytes())
            .map_err(|e| e.to_string())
            .and_then(|s| s.demangle().map_err(|e| e.to_string()));
        compared += 1;
        rendered += usize::from(ours.is_ok());
        if ours != theirs {
            differ.push(format!("{name}: ours {ours:?}, upstream {theirs:?}"));
        }
    }
    eprintln!(
        "{compared} names compared, {rendered} rendered, {} differ",
        differ.len()
    );
    assert!(compared >= 1000, "only {} names compared", compared);
    assert!(differ.is_empty(), "{}", differ.join("\n"));
}
