//! Task X86-RECALL C1b part 3 (review finding 7): the opt-out,
//! `FunctionMapOptions::without_x86_discovery`, builds the same function
//! starts and the same candidates (start and evidence) as FACTS 29, compared
//! as sets through their digests, not as counts. The FACTS 29 side was
//! recorded from a 2b477cdd build by `x86_optout_record.rs`. Every in-tree
//! input is compared on every host; a host DLL only while it is the file
//! recorded (its SHA-256 names it).

mod host_files;
mod x86_optout;

use rdex::function_map::{FunctionMap, FunctionMapOptions};
use rdex::pe_image::PeImage;

#[test]
fn without_x86_discovery_the_sets_are_facts_29s() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let record =
        std::fs::read_to_string(root.join(x86_optout::RECORD)).expect("the record is checked in");
    let recorded: Vec<&str> = record
        .lines()
        .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
        .collect();
    let inputs = x86_optout::inputs(root);
    assert_eq!(recorded.len(), inputs.len(), "one record line per input");
    let options = FunctionMapOptions::new().without_x86_discovery();
    let (mut compared, mut repo) = (0, 0);
    let mut skipped = Vec::new();
    for ((name, path), expected) in inputs.iter().zip(&recorded) {
        let fields: Vec<&str> = expected.split('\t').collect();
        assert_eq!(fields[0], name, "the record's order is the inputs'");
        let bytes = match host_files::read(path) {
            Ok(bytes) => bytes,
            Err(failure) if failure.is_absent() && !name.starts_with("repo:") => {
                println!("{name}: absent on this host, not compared");
                skipped.push(name.as_str());
                continue;
            }
            Err(failure) => panic!("{name}: {failure}"),
        };
        if x86_optout::sha256(&bytes) != fields[1] {
            assert!(!name.starts_with("repo:"), "{name} changed in the tree");
            println!("{name}: not the file recorded, not compared");
            skipped.push(name.as_str());
            continue;
        }
        let image = PeImage::load(&bytes).unwrap_or_else(|e| panic!("{name}: {e}"));
        let map = FunctionMap::of_with(&image, None, &options).expect("no probe");
        assert_eq!(
            x86_optout::line(name, &bytes, &map),
            *expected,
            "{name}: the opt-out's starts or candidates differ from FACTS 29's"
        );
        compared += 1;
        repo += usize::from(name.starts_with("repo:"));
    }
    println!("{compared} of {} inputs compared", inputs.len());
    // C1c part 4: the host half's loss is said loudly. C1d part 4: and is a
    // failure where it must not happen, under the gate's strict variable:
    // with RDEX_REQUIRE_X86_OPTOUT_HOST=1 (the host the record was made on,
    // until a Windows update moves its DLLs; the record's regeneration is
    // documented in x86_optout_record.rs) every host input is compared.
    let host = inputs.len() - repo;
    if !skipped.is_empty() {
        println!(
            "WARNING: {} of {host} host inputs were not compared ({}): the opt-out's host half is weaker by them",
            skipped.len(),
            skipped.join(", ")
        );
    }
    if std::env::var(STRICT).as_deref() == Ok("1") {
        assert!(
            skipped.is_empty(),
            "{STRICT}=1, but {} of the {host} host inputs were not compared: {}",
            skipped.len(),
            skipped.join(", ")
        );
    }
    assert!(repo >= 7, "every in-tree input is compared");
}

/// The gate's strict variable for the opt-out's host half (C1d part 4).
const STRICT: &str = "RDEX_REQUIRE_X86_OPTOUT_HOST";
