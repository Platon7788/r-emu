//! rdex (task FUZZ fix round 1, vendor hygiene): the vendored crate renders
//! every name of a real-name corpus as upstream `msvc-demangler` 0.11.0
//! does — the depth counter, the shared replays, the output cap and the
//! string-escape check change no answer a real name gets.
//!
//! The corpus is `upstream_equivalence.names`, a fixed extract of the
//! 20,657 distinct `?` names in `combase.pdb` (the PDB task H1 measured on,
//! README.md), pinned by its digest so a changed corpus is a reviewed
//! change. The whole corpus (or any other list, one name per line) is
//! compared with
//! `RDEX_VENDOR_EQUIVALENCE_NAMES=<file> cargo test -p rdex-msvc-demangler --test upstream_equivalence`.

use msvc_demangler::{demangle, DemangleFlags};

const NAMES: &str = include_str!("upstream_equivalence.names");
const NAMES_DIGEST: u64 = 9_211_566_403_861_070_099;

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
        let ours = demangle(name, DemangleFlags::COMPLETE).map_err(|e| e.to_string());
        let theirs = msvc_demangler_upstream::demangle(
            name,
            msvc_demangler_upstream::DemangleFlags::COMPLETE,
        )
        .map_err(|e| e.to_string());
        compared += 1;
        rendered += usize::from(ours.is_ok());
        // An error's text may name what the vendored crate added (the depth
        // limit): two refusals agree whatever each says.
        if ours.is_ok() != theirs.is_ok() || (ours.is_ok() && ours != theirs) {
            differ.push(format!("{}: ours {:?}, upstream {:?}", name, ours, theirs));
        }
    }
    eprintln!(
        "{} names compared, {} rendered, {} differ",
        compared,
        rendered,
        differ.len()
    );
    assert!(compared >= 1000, "only {} names compared", compared);
    assert!(differ.is_empty(), "{}", differ.join("\n"));
}
