//! `cargo xtask demangle-eval --corpus <dir> [--out <dir>] [--write-sample <dir>] [--sample-size <n>]`
//!
//! rdex's MSVC demangler (`rdex::demangle::msvc`, which is `rdex-undname`)
//! against dbghelp's `UnDecorateSymbolNameW` over DEMANGLE-EVAL's corpus: the
//! off-line, full-size counterpart of the gate's sample leg in
//! `tests/demangle_host_oracle.rs` (task DEMANGLE-UNDNAME, phase B).
//!
//! * `--corpus` is a DEMANGLE-EVAL corpus directory: `manifest.tsv` and one
//!   `<source>.names` per source (`D:\wdem\corpus` on the host that built it,
//!   1,221,711 distinct names). It is not in the repository.
//! * The run prints, and with `--out` writes to `summary.md`: exact agreement
//!   with dbghelp's text (the default style, `OutputStyle::Dbghelp`, against
//!   dbghelp with its ` __ptr64` tokens dropped; task DEMANGLE-UNDNAME phase
//!   C), then DEMANGLE-EVAL's meaning verdicts (exact, spelling-only, wrong
//!   meaning, refused), overall and for the `?` symbols and the `.?A`
//!   descriptors; every row that is not exact, by who-is-right label.
//!   `residual.tsv`, `wrong-meaning.tsv` and `refusals.tsv` beside it hold
//!   every row.
//! * `--write-sample <dir>` writes the gate's sample: `sample.names`, a
//!   stratified, deterministic selection of about `--sample-size` names
//!   (default 50,000) in which every row that differs from dbghelp or that
//!   rdex refuses appears, and `known.tsv`, `kind \t label \t digest \t name`
//!   for every name of the sample that is not exact: the label says who is
//!   right, the digest is FNV-1a of rdex's answer. It prints the sample's
//!   FNV-1a digest, which the gate leg pins.
//!
//! Exactness and the labels are `tests/demangle_oracle/spelling.rs`'s
//! (`is_exact`, `residual_label`), the code the gate leg uses. The figures are dated in `docs/demangle-eval-2026-09.md`; this
//! is not a gate step, and it needs a Windows host with dbghelp.

#[path = "../tests/demangle_oracle/spelling.rs"]
mod spelling;

use spelling::{
    Verdict, constructs, is_exact, rendering_digest, residual_kind, residual_label, verdict,
    wrong_meaning_cause,
};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Instant;

#[cfg(windows)]
mod host {
    //! dbghelp's `UnDecorateSymbolNameW`, bound by path the way the oracle
    //! binds it (`RDEX_DBGHELP`, then the SDK's Debuggers copy, then
    //! System32's).
    use std::ffi::c_void;
    use std::path::{Path, PathBuf};
    use std::sync::OnceLock;

    type Handle = *mut c_void;
    type UnDecorateFn = unsafe extern "system" fn(*const u16, *mut u16, u32, u32) -> u32;

    unsafe extern "system" {
        fn LoadLibraryW(name: *const u16) -> Handle;
        fn GetProcAddress(module: Handle, name: *const u8) -> *const c_void;
    }

    pub struct Dbghelp {
        pub path: PathBuf,
        undecorate: UnDecorateFn,
    }

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn candidates() -> Vec<PathBuf> {
        let mut out = Vec::new();
        if let Some(explicit) = std::env::var_os("RDEX_DBGHELP") {
            out.push(PathBuf::from(explicit));
        }
        for kits in ["ProgramFiles(x86)", "ProgramFiles"] {
            if let Some(root) = std::env::var_os(kits) {
                out.push(
                    Path::new(&root)
                        .join("Windows Kits")
                        .join("10")
                        .join("Debuggers")
                        .join("x64")
                        .join("dbghelp.dll"),
                );
            }
        }
        if let Some(windir) = std::env::var_os("SystemRoot") {
            out.push(Path::new(&windir).join("System32").join("dbghelp.dll"));
        }
        out
    }

    pub fn get() -> Option<&'static Dbghelp> {
        static BOUND: OnceLock<Option<Dbghelp>> = OnceLock::new();
        BOUND
            .get_or_init(|| {
                for path in candidates() {
                    if !path.is_file() {
                        continue;
                    }
                    let name = wide(&path.to_string_lossy());
                    // SAFETY: `name` is NUL-terminated; the export name is a
                    // NUL-terminated literal; the pointer `GetProcAddress`
                    // returns is `UnDecorateSymbolNameW`, whose signature
                    // dbghelp documents as the one `UnDecorateFn` spells.
                    unsafe {
                        let module = LoadLibraryW(name.as_ptr());
                        if module.is_null() {
                            continue;
                        }
                        let proc = GetProcAddress(module, c"UnDecorateSymbolNameW".as_ptr().cast());
                        if proc.is_null() {
                            continue;
                        }
                        let undecorate = std::mem::transmute::<*const c_void, UnDecorateFn>(proc);
                        return Some(Dbghelp { path, undecorate });
                    }
                }
                None
            })
            .as_ref()
    }

    /// `UNDNAME_COMPLETE`; `None` when dbghelp returns 0 or hands the input
    /// back (its "not decorated").
    pub fn undecorate_raw(name: &str) -> Option<String> {
        let lib = get()?;
        let input = wide(name);
        let mut out = vec![0u16; 1 << 17];
        let len = u32::try_from(out.len()).unwrap_or(u32::MAX);
        // SAFETY: `input` is NUL-terminated and `out` is valid for `len`
        // UTF-16 units, the length passed.
        let n = unsafe { (lib.undecorate)(input.as_ptr(), out.as_mut_ptr(), len, 0) };
        if n == 0 {
            return None;
        }
        let s = String::from_utf16_lossy(&out[..n as usize]);
        (s != name).then_some(s)
    }
}

/// dbghelp's answer in the shape `rdex::demangle::msvc` answers: a `.?A…`
/// descriptor through its `??_R0…@8` symbol with the suffix dropped; any
/// other descriptor through a variable of that type, the variable's name
/// dropped.
#[cfg(windows)]
fn host_answer(name: &str) -> Option<String> {
    if let Some(descriptor) = name.strip_prefix('.') {
        if descriptor.starts_with("?A") {
            let full = host::undecorate_raw(&format!("??_R0{descriptor}@8"))?;
            return Some(
                full.strip_suffix(" `RTTI Type Descriptor'")
                    .map(str::to_string)
                    .unwrap_or(full),
            );
        }
        let full = host::undecorate_raw(&format!("?rdex_rtti_type@@3{descriptor}A"))?;
        return Some(
            full.replacen(" rdex_rtti_type", "", 1)
                .replacen("rdex_rtti_type", "", 1),
        );
    }
    host::undecorate_raw(name)
}

#[cfg(not(windows))]
fn host_answer(_: &str) -> Option<String> {
    None
}

/// FNV-1a 64, the digest the gate pins the sample by.
fn fnv1a(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0xcbf2_9ce4_8422_2325, |h, &b| {
        (h ^ u64::from(b)).wrapping_mul(0x0000_0100_0000_01b3)
    })
}

struct Row {
    name: String,
    host: Option<String>,
    ours: Result<String, String>,
    verdict: Verdict,
    /// dbghelp's text exactly, modulo ` __ptr64` (phase C).
    exact: bool,
}

impl Row {
    /// The named reason a row is not "same meaning", as `known.tsv` spells it.
    fn cause(&self) -> String {
        match (&self.host, &self.ours) {
            (Some(h), Ok(o)) => wrong_meaning_cause(&self.name, h, o).to_string(),
            (Some(_), Err(e)) => format!("rdex refuses: {e}"),
            (None, Ok(_)) => "dbghelp refuses".to_string(),
            (None, Err(_)) => "both refuse".to_string(),
        }
    }
}

fn load_corpus(dir: &Path) -> Result<Vec<String>, String> {
    let manifest = std::fs::read_to_string(dir.join("manifest.tsv"))
        .map_err(|e| format!("{}: {e}", dir.join("manifest.tsv").display()))?;
    let mut all = BTreeSet::new();
    for line in manifest.lines().filter(|l| !l.starts_with('#')) {
        let source = line.split('\t').next().unwrap_or_default();
        let path = dir.join(format!("{source}.names"));
        let text =
            std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        all.extend(text.lines().filter(|l| !l.is_empty()).map(str::to_string));
    }
    Ok(all.into_iter().collect())
}

fn pct(a: usize, b: usize) -> String {
    if b == 0 {
        "-".into()
    } else {
        format!("{:.3}%", 100.0 * a as f64 / b as f64)
    }
}

fn table(out: &mut String, label: &str, rows: &[&Row]) {
    let answered = rows.iter().filter(|r| r.host.is_some()).count();
    let count = |v: Verdict| rows.iter().filter(|r| r.verdict == v).count();
    let same = count(Verdict::Exact) + count(Verdict::ExactModPtr64) + count(Verdict::SpellingOnly);
    let exact = rows.iter().filter(|r| r.exact).count();
    let _ = writeln!(
        out,
        "| {label} | {} | {answered} | {exact} ({}) | {} | {} | {} ({}) | {} | {} | {} |",
        rows.len(),
        pct(exact, answered),
        count(Verdict::Exact) + count(Verdict::ExactModPtr64),
        count(Verdict::SpellingOnly),
        same,
        pct(same, answered),
        count(Verdict::WrongMeaning),
        count(Verdict::Refused),
        count(Verdict::HostRefused),
    );
}

/// The gate's sample: every row that differs from dbghelp's text or that
/// rdex refuses, up to 300 of each other kind (dbghelp refuses, both refuse)
/// per label, and the rest of `size` spread over the primary constructs of
/// the exact rows — at least 300 each where there are
/// that many, then in proportion. Deterministic: within a stratum, names are
/// taken in FNV-1a order.
fn sample(rows: &[Row], size: usize) -> Vec<&Row> {
    let mut strata: BTreeMap<String, Vec<&Row>> = BTreeMap::new();
    for r in rows {
        let key = if r.exact {
            format!("exact/{}", constructs(&r.name, r.host.as_deref())[0])
        } else {
            format!(
                "{}/{}",
                residual_kind(r.host.as_deref(), &r.ours),
                residual_label(&r.name, r.host.as_deref(), &r.ours)
            )
        };
        strata.entry(key).or_default().push(r);
    }
    for list in strata.values_mut() {
        list.sort_by_key(|r| fnv1a(r.name.as_bytes()));
    }
    let mut chosen: Vec<&Row> = Vec::new();
    for (key, list) in &strata {
        if key.starts_with("differs/") || key.starts_with("rdex-refuses/") {
            chosen.extend(list.iter().copied());
        } else if !key.starts_with("exact/") {
            chosen.extend(list.iter().take(300).copied());
        }
    }
    let same: Vec<(&String, &Vec<&Row>)> = strata
        .iter()
        .filter(|(k, _)| k.starts_with("exact/"))
        .collect();
    let mut taken: BTreeMap<&String, usize> = BTreeMap::new();
    for (key, list) in &same {
        let n = list.len().min(300);
        taken.insert(key, n);
    }
    let floor_total: usize = taken.values().sum::<usize>() + chosen.len();
    let remaining = size.saturating_sub(floor_total);
    let pool: usize = same.iter().map(|(k, l)| l.len() - taken[k]).sum();
    for (key, list) in &same {
        let spare = list.len() - taken[key];
        let extra = if pool == 0 {
            0
        } else {
            (spare as u128 * remaining as u128 / pool as u128) as usize
        };
        let n = taken[key] + extra.min(spare);
        chosen.extend(list.iter().take(n).copied());
    }
    chosen.sort_by(|a, b| a.name.cmp(&b.name));
    chosen.dedup_by(|a, b| a.name == b.name);
    chosen
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let value = |flag: &str| {
        args.iter()
            .position(|a| a == flag)
            .and_then(|i| args.get(i + 1))
            .cloned()
    };
    let Some(corpus) = value("--corpus") else {
        eprintln!(
            "usage: demangle_eval --corpus <dir> [--out <dir>] [--write-sample <dir>] [--sample-size <n>]"
        );
        return ExitCode::from(2);
    };
    let size: usize = match value("--sample-size").map(|s| s.parse()) {
        None => 50_000,
        Some(Ok(n)) if n > 0 => n,
        Some(_) => {
            eprintln!("--sample-size takes a positive whole number");
            return ExitCode::from(2);
        }
    };
    let names = match load_corpus(&PathBuf::from(&corpus)) {
        Ok(names) if !names.is_empty() => names,
        Ok(_) => {
            eprintln!("{corpus}: no names");
            return ExitCode::from(1);
        }
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(1);
        }
    };
    #[cfg(windows)]
    let reference = match host::get() {
        Some(lib) => format!("dbghelp {}", lib.path.display()),
        None => {
            eprintln!("no dbghelp.dll could be bound; this measurement needs one");
            return ExitCode::from(1);
        }
    };
    #[cfg(not(windows))]
    let reference = {
        eprintln!("this measurement needs Windows and dbghelp");
        return ExitCode::from(1);
    };
    let start = Instant::now();
    let rows: Vec<Row> = names
        .into_iter()
        .map(|name| {
            let host = host_answer(&name);
            let ours = rdex::demangle::msvc(&name).map_err(|e| match e {
                rdex::demangle::DemangleError::Rejected { reason, .. } => reason,
                other => other.to_string(),
            });
            let verdict = verdict(&name, host.as_deref(), &ours);
            let exact = is_exact(host.as_deref(), &ours);
            Row {
                name,
                host,
                ours,
                verdict,
                exact,
            }
        })
        .collect();
    let took = start.elapsed();

    let mut s = String::new();
    let _ = writeln!(s, "# rdex::demangle::msvc against {reference}\n");
    let _ = writeln!(
        s,
        "corpus `{corpus}`, {} distinct names, {:.1} s\n",
        rows.len(),
        took.as_secs_f64()
    );
    let _ = writeln!(
        s,
        "| population | names | dbghelp answers | **exact text (default style)** | exact mod ptr64 | spelling-only | same meaning | wrong | refused | dbghelp refuses, rdex answers |"
    );
    let _ = writeln!(s, "|---|---|---|---|---|---|---|---|---|---|");
    let all: Vec<&Row> = rows.iter().collect();
    let symbols: Vec<&Row> = rows.iter().filter(|r| r.name.starts_with('?')).collect();
    let descriptors: Vec<&Row> = rows.iter().filter(|r| r.name.starts_with(".?A")).collect();
    table(&mut s, "all", &all);
    table(&mut s, "`?` symbols", &symbols);
    table(&mut s, "`.?A` descriptors", &descriptors);

    let mut causes: BTreeMap<String, (usize, &Row)> = BTreeMap::new();
    let mut wrong_tsv = String::new();
    let mut refusal_tsv = String::new();
    for r in &rows {
        match r.verdict {
            Verdict::WrongMeaning => {
                let e = causes.entry(r.cause()).or_insert((0, r));
                e.0 += 1;
                let _ = writeln!(
                    wrong_tsv,
                    "{}\t{}\t{}\t{}",
                    r.cause(),
                    r.name,
                    r.host.as_deref().unwrap_or(""),
                    r.ours.as_deref().unwrap_or("")
                );
            }
            Verdict::Refused => {
                let e = causes.entry(r.cause()).or_insert((0, r));
                e.0 += 1;
                let _ = writeln!(
                    refusal_tsv,
                    "{}\t{}\t{}",
                    r.cause(),
                    r.name,
                    r.host.as_deref().unwrap_or("")
                );
            }
            _ => {}
        }
    }
    let mut labels: BTreeMap<String, (usize, &Row)> = BTreeMap::new();
    let mut residual_tsv = String::new();
    for r in rows.iter().filter(|r| !r.exact) {
        let kind = residual_kind(r.host.as_deref(), &r.ours);
        let label = residual_label(&r.name, r.host.as_deref(), &r.ours);
        let e = labels.entry(format!("{kind}: {label}")).or_insert((0, r));
        e.0 += 1;
        let _ = writeln!(
            residual_tsv,
            "{kind}\t{label}\t{}\t{}\t{}",
            r.name,
            r.host.as_deref().unwrap_or(""),
            r.ours.as_deref().unwrap_or_else(|e| e)
        );
    }
    let _ = writeln!(
        s,
        "\n| not exact: kind and who is right | names | example |"
    );
    let _ = writeln!(s, "|---|---|---|");
    let mut sorted_labels: Vec<_> = labels.iter().collect();
    sorted_labels.sort_by_key(|a| std::cmp::Reverse(a.1.0));
    for (label, (n, r)) in sorted_labels {
        let _ = writeln!(
            s,
            "| {} | {n} | `{}` |",
            label.replace('|', "\\|"),
            r.name
                .chars()
                .take(120)
                .collect::<String>()
                .replace('`', "'")
        );
    }
    let _ = writeln!(s, "\n| wrong meaning or refused: cause | names | example |");
    let _ = writeln!(s, "|---|---|---|");
    let mut sorted: Vec<_> = causes.iter().collect();
    sorted.sort_by_key(|a| std::cmp::Reverse(a.1.0));
    for (cause, (n, r)) in sorted {
        let _ = writeln!(
            s,
            "| {} | {n} | `{}` |",
            cause.replace('|', "\\|"),
            r.name
                .chars()
                .take(120)
                .collect::<String>()
                .replace('`', "'")
        );
    }
    print!("{s}");
    if let Some(out) = value("--out") {
        let out = PathBuf::from(out);
        let written = std::fs::create_dir_all(&out)
            .and_then(|()| std::fs::write(out.join("summary.md"), &s))
            .and_then(|()| std::fs::write(out.join("wrong-meaning.tsv"), &wrong_tsv))
            .and_then(|()| std::fs::write(out.join("refusals.tsv"), &refusal_tsv))
            .and_then(|()| std::fs::write(out.join("residual.tsv"), &residual_tsv));
        if let Err(e) = written {
            eprintln!("{}: {e}", out.display());
            return ExitCode::from(1);
        }
    }
    if let Some(dir) = value("--write-sample") {
        let chosen = sample(&rows, size);
        let mut names_text = String::new();
        let mut known = String::from(
            "# kind\tlabel\tdigest\tname: every name of sample.names whose rendering is not dbghelp's text exactly; the label says who is right, the digest is FNV-1a 64 of rdex's answer (written by examples/demangle_eval.rs)\n",
        );
        for r in &chosen {
            names_text.push_str(&r.name);
            names_text.push('\n');
            if !r.exact {
                let _ = writeln!(
                    known,
                    "{}\t{}\t{}\t{}",
                    residual_kind(r.host.as_deref(), &r.ours),
                    residual_label(&r.name, r.host.as_deref(), &r.ours),
                    rendering_digest(&r.ours),
                    r.name
                );
            }
        }
        let dir = PathBuf::from(dir);
        let written = std::fs::create_dir_all(&dir)
            .and_then(|()| std::fs::write(dir.join("sample.names"), &names_text))
            .and_then(|()| std::fs::write(dir.join("known.tsv"), &known));
        if let Err(e) = written {
            eprintln!("{}: {e}", dir.display());
            return ExitCode::from(1);
        }
        println!(
            "\nsample: {} names, {} named entries, FNV-1a {:016x}",
            chosen.len(),
            known.lines().count() - 1,
            fnv1a(names_text.as_bytes())
        );
    }
    ExitCode::SUCCESS
}
