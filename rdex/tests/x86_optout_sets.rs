//! Task X86-RECALL C1b part 3 (review finding 7): the opt-out,
//! `FunctionMapOptions::without_x86_discovery`, builds the same function
//! starts and the same candidates (start and evidence) as FACTS 29, compared
//! as sets through their digests, not as counts. The FACTS 29 side was
//! recorded from a 2b477cdd build by `x86_optout_record.rs`. Every in-tree
//! input is compared on every host; a host DLL only while it is the file
//! recorded (its SHA-256 names it). Task X86-REVIEWFIX (adversarial review
//! Medium 2): also field by field against `x86_optout_fields.recorded`
//! (names, aliases, sources, evidence, data and diagnostics, recorded from
//! the same 2b477cdd build), with no PE0370..PE0376, and the same map
//! through `of_parsed_with` and `of_file_with`.

mod host_files;
mod x86_optout;

use rdex::function_map::{FunctionMap, FunctionMapOptions};
use rdex::parsed_image::ParsedImage;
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
    let fields_record = std::fs::read_to_string(root.join(x86_optout::FIELDS_RECORD))
        .expect("the field record is checked in");
    let fields_recorded: Vec<&str> = fields_record
        .lines()
        .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
        .collect();
    let inputs = x86_optout::inputs(root);
    assert_eq!(recorded.len(), inputs.len(), "one record line per input");
    assert_eq!(
        fields_recorded.len(),
        inputs.len(),
        "one field record line per input"
    );
    let options = FunctionMapOptions::new().without_x86_discovery();
    let (mut compared, mut repo) = (0, 0);
    let mut skipped = Vec::new();
    for (((name, path), expected), expected_fields) in
        inputs.iter().zip(&recorded).zip(&fields_recorded)
    {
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
        // Task X86-REVIEWFIX (adversarial review Medium 2): the rest of
        // the promise, field by field (names, aliases, sources, evidence,
        // data, diagnostics), and none of x86 discovery's codes.
        assert_eq!(
            x86_optout::fields_line(name, &bytes, &map),
            *expected_fields,
            "{name}: the opt-out's names, aliases, evidence, data or diagnostics differ from FACTS 29's"
        );
        let discovery_codes: Vec<&str> = map
            .diagnostics()
            .iter()
            .map(|e| e.code)
            .filter(|code| DISCOVERY_CODES.contains(code))
            .collect();
        assert!(
            discovery_codes.is_empty(),
            "{name}: the opt-out's map carries x86 discovery's {discovery_codes:?}"
        );
        // The other `_with` doors honour the opt-out alike: `of_parsed_with`
        // builds this same map, diagnostics included; `of_file_with` (type
        // recovery run, the loader's notes prepended) builds the map
        // `of_with_type_recovery_with` builds under the opt-out, with none of
        // discovery's codes.
        let parsed = FunctionMap::of_parsed_with(&ParsedImage::new(&image), None, &options)
            .expect("no probe");
        assert!(
            parsed.fingerprint() == map.fingerprint() && parsed.diagnostics() == map.diagnostics(),
            "{name}: of_parsed_with under the opt-out differs from of_with"
        );
        let file = FunctionMap::of_file_with(&bytes, &options).expect("the file maps");
        let recovered =
            FunctionMap::of_with_type_recovery_with(&image, &options).expect("no probe");
        assert_eq!(
            file.fingerprint(),
            recovered.fingerprint(),
            "{name}: of_file_with under the opt-out differs from of_with_type_recovery_with"
        );
        assert!(
            !file
                .diagnostics()
                .iter()
                .any(|e| DISCOVERY_CODES.contains(&e.code)),
            "{name}: of_file_with under the opt-out carries x86 discovery's codes"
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

/// The codes x86 discovery makes, none of which the opt-out makes.
const DISCOVERY_CODES: [&str; 7] = [
    "PE0370", "PE0371", "PE0372", "PE0373", "PE0374", "PE0375", "PE0376",
];

/// The gate's strict variable for the opt-out's host half (C1d part 4).
const STRICT: &str = "RDEX_REQUIRE_X86_OPTOUT_HOST";
