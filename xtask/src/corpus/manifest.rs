//! The corpus manifest (task DUMP-CORPUS): one row per dump, tab-separated,
//! under a header naming the columns. `D:\rdex-corpus\manifest.tsv` lists
//! every dump; [`COMMITTED`] is its copy with the witness rows only (a real
//! process's dumps are never listed in the repository).

use std::path::Path;

/// The committed copy, relative to the workspace root.
pub(crate) const COMMITTED: &str = "rdex/tests/dump_corpus/manifest.tsv";

pub(crate) const COLUMNS: [&str; 9] = [
    "path", "sha256", "size", "writer", "flags", "process", "arch", "moment", "truth",
];

/// The moments a row may name: the opening bracket (also the first of the
/// stability pair), the pair's second a second later, a writer between,
/// and the closing bracket.
pub(crate) const MOMENTS: [&str; 4] = ["t0", "t1", "mid", "t2"];

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Row {
    /// Relative to the corpus root, `/`-separated.
    pub path: String,
    pub sha256: String,
    pub size: u64,
    /// `dbghelp64`, `dbghelp32`, `cdb-x64`, `cdb-x86`, `manual`.
    pub writer: String,
    /// `full=0x2`, `/ma`, … or `-`.
    pub flags: String,
    /// `witness:<label>` or `real:<label>`.
    pub process: String,
    /// The process's architecture and the dump's view: `x86/native-of-wow64`.
    pub arch: String,
    pub moment: String,
    /// The truth file, relative to the corpus root, or `-`.
    pub truth: String,
}

pub(crate) fn parse(text: &str) -> Result<Vec<Row>, String> {
    let mut lines = text.lines().filter(|l| !l.starts_with('#'));
    let header = lines.next().ok_or("manifest: empty")?;
    if header.split('\t').collect::<Vec<_>>() != COLUMNS {
        return Err(format!("manifest: header {header:?}, expected {COLUMNS:?}"));
    }
    lines
        .enumerate()
        .map(|(i, line)| {
            let c: Vec<&str> = line.split('\t').collect();
            if c.len() != COLUMNS.len() {
                return Err(format!("manifest row {}: {} fields", i + 1, c.len()));
            }
            let row = Row {
                path: c[0].into(),
                sha256: c[1].into(),
                size: c[2]
                    .parse()
                    .map_err(|_| format!("manifest row {}: size {:?}", i + 1, c[2]))?,
                writer: c[3].into(),
                flags: c[4].into(),
                process: c[5].into(),
                arch: c[6].into(),
                moment: c[7].into(),
                truth: c[8].into(),
            };
            check(&row).map_err(|e| format!("manifest row {}: {e}", i + 1))?;
            Ok(row)
        })
        .collect()
}

fn check(row: &Row) -> Result<(), String> {
    if row.sha256.len() != 64 || !row.sha256.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(format!("sha256 {:?}", row.sha256));
    }
    if !MOMENTS.contains(&row.moment.as_str()) {
        return Err(format!("moment {:?}", row.moment));
    }
    let witness = row.process.starts_with("witness:");
    if !witness && !row.process.starts_with("real:") {
        return Err(format!("process {:?}", row.process));
    }
    // A witness's dump has its truth beside it; a real process's has none.
    if witness == (row.truth == "-") {
        return Err(format!("truth {:?} for {}", row.truth, row.process));
    }
    if row.path.contains('\\') || row.path.starts_with('/') || row.path.contains(':') {
        return Err(format!("path {:?} is not relative with /", row.path));
    }
    if !(row.arch.starts_with("x64/") || row.arch.starts_with("x86/")) {
        return Err(format!("arch {:?}", row.arch));
    }
    Ok(())
}

pub(crate) fn render(rows: &[Row]) -> String {
    let mut s = String::from(
        "# The dump corpus (task DUMP-CORPUS), written by `cargo xtask dump-corpus`. The dumps live outside the repository (D:\\rdex-corpus); this lists each one's hash and how it was taken. `cargo xtask corpus-check` reads it.\n",
    );
    s.push_str(&COLUMNS.join("\t"));
    s.push('\n');
    for r in rows {
        s.push_str(&format!(
            "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
            r.path, r.sha256, r.size, r.writer, r.flags, r.process, r.arch, r.moment, r.truth
        ));
    }
    s
}

pub(crate) fn read(path: &Path) -> Result<Vec<Row>, String> {
    parse(&std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?)
}

pub(crate) fn write(path: &Path, rows: &[Row]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
    }
    for r in rows {
        check(r).map_err(|e| format!("refusing to write a bad row: {e}"))?;
    }
    std::fs::write(path, render(rows)).map_err(|e| format!("{}: {e}", path.display()))
}

/// The committed matrix spec (DUMP-CORPUS fix round 1): the cells
/// `dump-corpus` takes, with nothing a run changes. The manifest with the
/// hashes lives only in the corpus.
pub(crate) const SPEC: &str = "rdex/tests/dump_corpus/matrix.tsv";

pub(crate) const SPEC_COLUMNS: [&str; 5] = ["process", "writer", "flags", "moment", "arch"];

/// `(process, writer, flags, moment, arch)`.
pub(crate) type Cell = (String, String, String, String, String);

pub(crate) fn cell_of(row: &Row) -> Cell {
    (
        row.process.clone(),
        row.writer.clone(),
        row.flags.clone(),
        row.moment.clone(),
        row.arch.clone(),
    )
}

pub(crate) fn parse_spec(_text: &str) -> Result<Vec<Cell>, String> {
    Err("not yet".into())
}

pub(crate) fn render_spec(_cells: &[Cell]) -> String {
    String::new()
}

/// The spec's cells the manifest's rows do not take.
pub(crate) fn missing_cells(_spec: &[Cell], _rows: &[Row]) -> Vec<Cell> {
    Vec::new()
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::util::workspace_root;

    fn row() -> Row {
        Row {
            path: "witness/x64/00-dbghelp64-full-t0.dmp".into(),
            sha256: "a".repeat(64),
            size: 10,
            writer: "dbghelp64".into(),
            flags: "full=0x2".into(),
            process: "witness:x64".into(),
            arch: "x64/native".into(),
            moment: "t0".into(),
            truth: "witness/x64/truth.json".into(),
        }
    }

    #[test]
    fn a_manifest_round_trips_and_bad_rows_are_refused() {
        let rows = vec![row()];
        assert_eq!(parse(&render(&rows)).unwrap(), rows);
        for bad in [
            Row {
                sha256: "zz".into(),
                ..row()
            },
            Row {
                moment: "later".into(),
                ..row()
            },
            Row {
                truth: "-".into(),
                ..row()
            },
            Row {
                process: "real:np".into(),
                ..row()
            },
            Row {
                path: r"D:\x.dmp".into(),
                ..row()
            },
            Row {
                arch: "arm64/native".into(),
                ..row()
            },
        ] {
            assert!(
                parse(&render(std::slice::from_ref(&bad))).is_err(),
                "{bad:?}"
            );
        }
        assert!(parse("path\tsha256\n").is_err());
    }

    /// The committed matrix spec is the cells `dump-corpus` takes, witness
    /// and real, and nothing a run changes: no hash, size or path
    /// (DUMP-CORPUS fix round 1, I6).
    #[test]
    fn the_committed_matrix_spec_is_the_matrix_dump_corpus_takes() {
        let text = std::fs::read_to_string(workspace_root().join(SPEC))
            .expect("the committed matrix spec");
        let cells = parse_spec(&text).expect("the spec parses");
        assert_eq!(cells, crate::corpus::run::matrix_cells());
        assert!(
            !text.contains("sha256") && !text.contains(".dmp"),
            "nothing a run changes"
        );
        assert!(
            !workspace_root()
                .join("rdex/tests/dump_corpus/manifest.tsv")
                .exists(),
            "no churning manifest is committed"
        );
    }

    /// The cells the local manifest lacks are reported: here, one witness
    /// row dropped.
    #[test]
    fn the_cells_a_manifest_lacks_are_named() {
        let spec = vec![
            cell_of(&row()),
            cell_of(&Row {
                moment: "t1".into(),
                ..row()
            }),
        ];
        assert!(
            missing_cells(
                &spec,
                &[
                    row(),
                    Row {
                        moment: "t1".into(),
                        ..row()
                    }
                ]
            )
            .is_empty()
        );
        assert_eq!(missing_cells(&spec, &[row()]), vec![spec[1].clone()]);
        assert!(parse_spec("process\twriter\n").is_err());
    }
}
