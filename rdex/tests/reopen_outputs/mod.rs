//! Task R39: one digest per output of the rdex calls VectRE's PE open and
//! function map make (`vect_image::Image::open_pe`, `Image::function_map`,
//! `vect_db::rdex_names`), in their order, through `rdex::facts` only — the
//! same calls as `examples/reopen_cost.rs`. Phase A of R39 makes those calls
//! faster and must not move any of these lines.
//!
//! Each line is `<what> <sha256 of the output's Debug form>`; the map is its
//! content fingerprint (its facts) plus a digest of its diagnostics, which the
//! fingerprint leaves out. `build_work` is the build's accounting, not an
//! output: it is reported apart ([`Outputs::work`]) and is not in the digest.

#![allow(dead_code)]

use rdex::facts::{
    FunctionMap, FunctionMapOptions, HandlerNames, ParsedImage, PeImage, PointerTableOptions,
    ReadOptions, cxx_seeds_from_parsed_with, entry_points_with_diagnostics,
    pointer_tables_from_parsed_with, read_pe_delay_imports_with_diagnostics,
    read_pe_exception_directory_typed, read_pe_exports_with_notes_typed,
    read_pe_imports_with_notes_typed, relocation_blocks_typed, scope_seeds_from_parsed_with,
};
use sha2::{Digest, Sha256};

/// The digests of one image's outputs.
pub struct Outputs {
    /// `(what, hex digest)`, in the order the calls are made.
    pub lines: Vec<(&'static str, String)>,
    /// The map's `build_work`, reported, not compared.
    pub work: u64,
}

impl Outputs {
    /// One digest over every line.
    pub fn combined(&self) -> String {
        let mut h = Sha256::new();
        for (what, digest) in &self.lines {
            h.update(what.as_bytes());
            h.update(b" ");
            h.update(digest.as_bytes());
            h.update(b"\n");
        }
        hex(&h.finalize())
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn digest_of(value: &impl std::fmt::Debug) -> String {
    hex(&Sha256::digest(format!("{value:?}").as_bytes()))
}

/// The outputs of `file`, or `None` when `PeImage::load` refuses it.
pub fn outputs(file: &[u8]) -> Option<Outputs> {
    let pe = PeImage::load(file).ok()?;
    let mut lines = Vec::new();
    lines.push(("load notes", digest_of(&pe.load_notes())));
    let exports = read_pe_exports_with_notes_typed(&pe);
    let pdata = read_pe_exception_directory_typed(&pe);
    let imports = read_pe_imports_with_notes_typed(&pe);
    let delay = read_pe_delay_imports_with_diagnostics(&pe);
    lines.push(("exports", digest_of(&exports)));
    lines.push((".pdata", digest_of(&pdata)));
    lines.push(("imports", digest_of(&imports)));
    lines.push(("delay imports", digest_of(&delay)));

    let mut parsed = ParsedImage::new(&pe).with_exception_directory_result(pdata.as_deref());
    if let Ok((e, _)) = &exports {
        parsed = parsed.with_exports(&e[..]);
    }
    if let Ok((i, n)) = &imports {
        parsed = parsed.with_imports(&i[..], &n[..]);
    }
    lines.push((
        "loader seeds",
        digest_of(&entry_points_with_diagnostics(&pe).map_err(|e| format!("{e:#}"))),
    ));
    let mut all_imports = imports.as_ref().map(|(i, _)| i.clone()).unwrap_or_default();
    if let Ok((d, _)) = &delay {
        all_imports.extend(d.iter().cloned());
    }
    let no_exports = Vec::new();
    let export_list = exports.as_ref().map_or(&no_exports, |(e, _)| e);
    let names = HandlerNames::new(&pe, &all_imports, export_list);
    let resolve = |va: u64| names.resolve(va);
    let read = ReadOptions::new();
    lines.push((
        "scope seeds",
        digest_of(
            &scope_seeds_from_parsed_with(&parsed, &resolve, &read).map_err(|e| format!("{e:#}")),
        ),
    ));
    lines.push((
        "cxx seeds",
        digest_of(
            &cxx_seeds_from_parsed_with(&parsed, &resolve, &read).map_err(|e| format!("{e:#}")),
        ),
    ));
    let functions = pdata.as_deref().unwrap_or(&[]);
    lines.push((
        "pointer tables",
        digest_of(&pointer_tables_from_parsed_with(
            &parsed,
            None,
            functions,
            None,
            &PointerTableOptions::new(),
        )),
    ));
    lines.push(("relocations", digest_of(&relocation_blocks_typed(&pe))));

    let mut parsed = ParsedImage::new(&pe).with_exception_directory_result(pdata.as_deref());
    if let Ok((e, _)) = &exports {
        parsed = parsed.with_exports(&e[..]);
    }
    if let Ok((i, n)) = &imports {
        parsed = parsed.with_imports(&i[..], &n[..]);
    }
    if let Ok((d, _)) = &delay {
        parsed = parsed.with_delay_imports(&d[..]);
    }
    let map = FunctionMap::of_parsed_with(&parsed, None, &FunctionMapOptions::new())
        .expect("no cancel probe");
    lines.push(("map facts", map.fingerprint().to_string()));
    lines.push(("map diagnostics", digest_of(map.diagnostics())));
    let base = map.base();
    let rendered: Vec<Vec<String>> = map.functions().iter().map(|f| f.names_at(base)).collect();
    lines.push(("names", digest_of(&rendered)));
    // Task X86-REVIEWFIX (adversarial review Medium 4): the fingerprint
    // above moves with its DOMAIN, so a DOMAIN bump moved every line and hid
    // whatever else moved on x64. These two lines do not move with it: the
    // x64 map's content from its fields (functions, candidates' starts and
    // evidence, data, diagnostics), and its candidates' reasons. Both feed
    // the combined digest, and `reopen_identity.rs` also pins the content
    // digest on its own expected line.
    if pe.is_64_bit() {
        lines.push(("x64 map content", crate::x86_optout::content_digest(&map)));
        let reasons: Vec<_> = map.candidates().iter().map(|c| c.reason).collect();
        lines.push(("x64 candidate reasons", digest_of(&reasons)));
    }
    let plain = FunctionMap::of(&pe, None);
    lines.push((
        "map of == of_parsed",
        if plain == map && plain.diagnostics() == map.diagnostics() {
            "same".to_string()
        } else {
            format!("DIFFERENT {}", plain.fingerprint())
        },
    ));
    Some(Outputs {
        lines,
        work: map.build_work(),
    })
}
