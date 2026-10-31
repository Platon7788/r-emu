//! Task R39: the output of VectRE's reopen calls, pinned.
//!
//! R39's Phase A makes `pointer_tables` and the function map faster and must
//! not change anything they answer. Two legs:
//!
//! * [`the_reopen_outputs_of_the_fixtures_are_pinned`] — every blind
//!   jump-table and RTTI fixture image (`jump_table_fixture`, `rtti_fixture`,
//!   hand-laid, no compiler in the loop), each through the calls of
//!   `reopen_outputs::outputs`, one combined digest per image against
//!   `reopen_identity.expected`. Re-take it with `RDEX_REOPEN_IDENTITY_BLESS=1`
//!   only for a change that is meant to move an answer, and say which in the
//!   commit.
//! * [`reopen_outputs_of_shipped_images`] — `#[ignore]`d: the same lines,
//!   uncombined, for shipped images (`parsed_image_corpus` and the paths in
//!   `R39_IDENTITY_IMAGES`, `;`-separated), written to `R39_IDENTITY_OUT`. A
//!   checked-in digest of a System32 file would go stale at the next Windows
//!   update, so that file is kept outside the repository and compared by
//!   `diff` across revisions, as `function_map_digest.rs` is.

mod host_files;
mod jump_table_fixture;
mod parsed_image_corpus;
mod pe_fixture;
mod reopen_outputs;
mod rtti_fixture;
mod x86_optout;

use std::fmt::Write as _;
use std::path::Path;

const EXPECTED: &str = "tests/reopen_identity.expected";

fn fixture_lines() -> String {
    let mut images: Vec<(String, Vec<u8>)> = Vec::new();
    for image in jump_table_fixture::all_images() {
        images.push((format!("jump_table_fixture::{}", image.name), image.file));
    }
    for image in rtti_fixture::all_images() {
        images.push((format!("rtti_fixture::{}", image.name), image.file));
    }
    assert!(
        images.len() >= 20,
        "only {} fixture images: the fixture lists shrank",
        images.len()
    );
    let mut out = String::new();
    for (name, file) in &images {
        let outputs = reopen_outputs::outputs(file)
            .unwrap_or_else(|| panic!("the fixture {name} does not load"));
        if let Some((what, line)) = outputs
            .lines
            .iter()
            .find(|(_, d)| d.starts_with("DIFFERENT"))
        {
            panic!("{name}: {what}: {line}");
        }
        writeln!(out, "{name} {}", outputs.combined()).unwrap();
        // Task X86-REVIEWFIX (review LOW-1): an x64 image's content digest on
        // its own line, so a fingerprint DOMAIN bump that moves every combined
        // line leaves this one visibly where it was. Its values were equal in
        // a 2b477cdd build and in this tree on all 15 x64 fixtures.
        if let Some((_, content)) = outputs.lines.iter().find(|(w, _)| *w == "x64 map content") {
            writeln!(out, "{name} x64-content {content}").unwrap();
        }
    }
    out
}

#[test]
fn the_reopen_outputs_of_the_fixtures_are_pinned() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(EXPECTED);
    let now = fixture_lines();
    if std::env::var_os("RDEX_REOPEN_IDENTITY_BLESS").is_some() {
        std::fs::write(&path, &now).expect("writing the expected file");
        return;
    }
    let recorded = std::fs::read_to_string(&path)
        .expect("reading tests/reopen_identity.expected")
        .replace("\r\n", "\n");
    let moved: Vec<String> = now
        .lines()
        .zip(recorded.lines())
        .filter(|(a, b)| a != b)
        .map(|(a, b)| format!("now: {a}\nrecorded: {b}"))
        .collect();
    assert!(
        moved.is_empty() && now.lines().count() == recorded.lines().count(),
        "the reopen outputs of {} fixture image(s) moved (of {} now, {} recorded); R39 Phase A must not move any. Re-bless (RDEX_REOPEN_IDENTITY_BLESS=1) only for a change meant to move an answer:\n{}",
        moved.len(),
        now.lines().count(),
        recorded.lines().count(),
        moved.join("\n")
    );
}

#[test]
#[ignore = "shipped images: writes R39_IDENTITY_OUT for a diff across revisions"]
fn reopen_outputs_of_shipped_images() {
    let mut paths: Vec<String> = parsed_image_corpus::CORPUS
        .iter()
        .map(|s| s.to_string())
        .collect();
    if let Ok(more) = std::env::var("R39_IDENTITY_IMAGES") {
        paths.extend(
            more.split(';')
                .filter(|s| !s.is_empty())
                .map(str::to_string),
        );
    }
    let mut out = String::new();
    for path in &paths {
        let file = match host_files::read(path) {
            Ok(file) => file,
            Err(failure) => {
                writeln!(out, "{path}: not read: {failure}").unwrap();
                continue;
            }
        };
        let started = std::time::Instant::now();
        match reopen_outputs::outputs(&file) {
            None => writeln!(out, "{path}: refused by PeImage::load").unwrap(),
            Some(outputs) => {
                writeln!(out, "{path}: combined {}", outputs.combined()).unwrap();
                for (what, digest) in &outputs.lines {
                    writeln!(out, "  {what} {digest}").unwrap();
                }
                eprintln!(
                    "{path}: work {} in {:.1} s",
                    outputs.work,
                    started.elapsed().as_secs_f64()
                );
            }
        }
    }
    let target = std::env::var("R39_IDENTITY_OUT").expect("R39_IDENTITY_OUT names the output file");
    std::fs::write(target, out).expect("writing R39_IDENTITY_OUT");
}
