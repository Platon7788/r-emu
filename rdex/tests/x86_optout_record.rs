//! Task X86-RECALL C1b part 3: the generator of `x86_optout.recorded`, the
//! FACTS 29 side of the opt-out's set test. It records `FunctionMap::of`,
//! which at FACTS 29 is the map without x86 discovery, so it runs only in a
//! FACTS 29 tree and refuses any other.
//!
//! # How the record was made
//!
//! 1. Export 2b477cdd apart: `git archive 2b477cdd | tar -x -C <dir>`.
//! 2. Copy this file and `rdex/tests/x86_optout/` into it.
//! 3. There, with its own target directory:
//!    `X86_OPTOUT_RECORD=<file> cargo test --release -p rdex --test x86_optout_record -- --ignored`
//! 4. Copy `<file>` to `rdex/tests/x86_optout.recorded`, and `<file>.fields`
//!    (task X86-REVIEWFIX: the field-level lines) to
//!    `rdex/tests/x86_optout_fields.recorded`.

mod x86_optout;

use rdex::function_map::FunctionMap;
use rdex::pe_image::PeImage;

#[test]
#[ignore = "a generator: run in a FACTS 29 tree, see the file's comment"]
fn record_from_a_facts_29_build() {
    assert_eq!(
        rdex::facts::FACTS_VERSION,
        29,
        "the record is FACTS 29's map: run this in a 2b477cdd tree"
    );
    let out = std::env::var_os("X86_OPTOUT_RECORD").unwrap_or_else(|| {
        panic!(
            "X86_OPTOUT_RECORD names the output, to be copied to rdex/{}",
            x86_optout::RECORD
        )
    });
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut text = String::from(
        "# FACTS 29's x86 maps (2b477cdd, FunctionMap::of): input, file SHA-256, SHA-256 of the sorted starts, SHA-256 of the sorted candidates (start and evidence, from its fields), starts, candidates.\n# Made by rdex/tests/x86_optout_record.rs; read by rdex/tests/x86_optout_sets.rs.\n",
    );
    let mut fields = String::from(
        "# FACTS 29's x86 maps (2b477cdd, FunctionMap::of), field by field: input, file SHA-256, SHA-256 of every function's fields (start, extent, fragments, names, sources, evidence, code), of every data symbol's, of every diagnostic's (code, severity, subject, message), then the three counts.\n# Made by rdex/tests/x86_optout_record.rs (task X86-REVIEWFIX); read by rdex/tests/x86_optout_sets.rs.\n",
    );
    for (name, path) in x86_optout::inputs(root) {
        let bytes = std::fs::read(&path).unwrap_or_else(|e| panic!("{name}: {e}"));
        let image = PeImage::load(&bytes).unwrap_or_else(|e| panic!("{name}: {e}"));
        let map = FunctionMap::of(&image, None);
        text.push_str(&x86_optout::line(&name, &bytes, &map));
        text.push('\n');
        fields.push_str(&x86_optout::fields_line(&name, &bytes, &map));
        fields.push('\n');
    }
    std::fs::write(&out, text).expect("the record is written");
    let mut fields_out = out.clone();
    fields_out.push(".fields");
    std::fs::write(&fields_out, fields).expect("the field record is written");
}
