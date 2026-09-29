//! `cargo run --release -p rdex --example demangle_sig_eval -- <mode>`
//!
//! Task DEMANGLE-SIG, off-line: the structure `rdex::demangle::msvc_structured`
//! answers, measured where the gate cannot reach.
//!
//! * `--corpus <dir>`: DEMANGLE-EVAL's corpus (`<source>.names` files,
//!   `D:\wdem\corpus` on the host that built it; not in the repository).
//!   Every distinct name through `msvc` and `msvc_structured`: the text must
//!   be the same, every structure must render to it, and each refusal is
//!   counted by reason. Then the cost: `msvc` alone against
//!   `msvc_structured`, interleaved rounds over the same names in one build.
//! * `--pdb <file>` (repeatable) or `--symbols <dir>` (every `.pdb` below
//!   it): the PDB oracle. Every public `?` symbol whose address is a
//!   procedure's in a module stream, joined by address, the procedure's type
//!   record read (`LF_PROCEDURE` / `LF_MFUNCTION`): parameter count, calling
//!   convention, and the class (`LF_MFUNCTION`'s class, by its `.?A` unique
//!   name demangled) against the structure. Every disagreement is printed
//!   with the PDB's record.
//! * `--write-sample <file>` with `--pdb`/`--symbols`: the gate's recorded
//!   PDB truth, a deterministic selection of the joined rows
//!   (`--sample-size`, default 4,000), `mangled \t truth` per line; see
//!   `tests/demangle_structure.rs`.

use rdex::demangle::msvc_signature::{CallingConvention, MemberKind, MsvcSymbol, StructureRefusal};
use rdex::demangle::{msvc, msvc_structured};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Instant;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut corpus = None;
    let mut pdbs = Vec::new();
    let mut sample = None;
    let mut sample_size = 4000usize;
    let mut i = 0;
    while i < args.len() {
        let value = args.get(i + 1).cloned();
        match (args[i].as_str(), value) {
            ("--corpus", Some(v)) => corpus = Some(PathBuf::from(v)),
            ("--pdb", Some(v)) => pdbs.push(PathBuf::from(v)),
            ("--symbols", Some(v)) => pdbs.extend(find_pdbs(Path::new(&v))),
            ("--write-sample", Some(v)) => sample = Some(PathBuf::from(v)),
            ("--sample-size", Some(v)) => sample_size = v.parse().unwrap_or(sample_size),
            (other, _) => {
                eprintln!("demangle_sig_eval: unknown or incomplete argument `{other}`");
                return ExitCode::from(2);
            }
        }
        i += 2;
    }
    if let Some(dir) = corpus {
        corpus_run(&dir);
    }
    if !pdbs.is_empty() {
        pdb_oracle(&pdbs, sample.as_deref(), sample_size);
    }
    ExitCode::SUCCESS
}

fn find_pdbs(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let Ok(entries) = std::fs::read_dir(dir) else {
        return out;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            out.extend(find_pdbs(&path));
        } else if path
            .extension()
            .is_some_and(|e| e.eq_ignore_ascii_case("pdb"))
        {
            out.push(path);
        }
    }
    out.sort();
    out
}

fn refusal_key(refusal: &StructureRefusal) -> String {
    match refusal {
        StructureRefusal::NotAFunctionOrVariable { kind } => {
            format!("not a function or variable: {kind:?}")
        }
        StructureRefusal::Unmodelled { construct } => format!("unmodelled: {construct:?}"),
        StructureRefusal::Limit { limit, reason, .. } => format!("limit: {limit:?}: {reason}"),
        StructureRefusal::TextMismatch { .. } => "TEXT MISMATCH".into(),
        other => format!("{other:?}"),
    }
}

fn corpus_run(dir: &Path) {
    let mut names = BTreeSet::new();
    let mut files: Vec<PathBuf> = std::fs::read_dir(dir)
        .map(|entries| {
            entries
                .flatten()
                .map(|e| e.path())
                .filter(|p| p.extension().is_some_and(|e| e == "names"))
                .collect()
        })
        .unwrap_or_default();
    files.sort();
    for file in &files {
        let text = std::fs::read_to_string(file).unwrap_or_default();
        for line in text.lines().filter(|l| !l.is_empty()) {
            names.insert(line.to_string());
        }
    }
    let names: Vec<String> = names.into_iter().collect();
    println!(
        "corpus: {} files, {} distinct names",
        files.len(),
        names.len()
    );

    let mut texts = 0usize;
    let mut structures = 0usize;
    let mut functions = 0usize;
    let mut variables = 0usize;
    let mut refusals: BTreeMap<String, (usize, String)> = BTreeMap::new();
    let mut mismatches = Vec::new();
    let mut text_differs = Vec::new();
    for name in &names {
        let text = msvc(name);
        let structured = msvc_structured(name);
        match (&text, &structured) {
            (Ok(text), Ok(answer)) => {
                texts += 1;
                if &answer.name != text {
                    text_differs.push(name.clone());
                }
                match &answer.structure {
                    Ok(symbol) => {
                        structures += 1;
                        match symbol {
                            MsvcSymbol::Function(_) => functions += 1,
                            _ => variables += 1,
                        }
                        if &symbol.to_string() != text {
                            mismatches.push(name.clone());
                        }
                    }
                    Err(StructureRefusal::TextMismatch { .. }) => mismatches.push(name.clone()),
                    Err(refusal) => {
                        let entry = refusals
                            .entry(refusal_key(refusal))
                            .or_insert((0, name.clone()));
                        entry.0 += 1;
                    }
                }
            }
            (Err(a), Err(b)) if a == b => {}
            _ => text_differs.push(name.clone()),
        }
    }
    println!(
        "texts {texts}; structures {structures} ({functions} functions, {variables} variables); text differs {}; structure does not render to its text {}",
        text_differs.len(),
        mismatches.len()
    );
    for (reason, (count, example)) in &refusals {
        println!("  {count:>8}  {reason}, e.g. {example}");
    }
    for name in mismatches.iter().chain(&text_differs).take(20) {
        println!("  MISMATCH {name}");
    }

    // The cost: interleaved rounds, `msvc` alone and `msvc_structured`,
    // over the `?` names only (a descriptor's structure is refused at once).
    let symbols: Vec<&String> = names.iter().filter(|n| n.starts_with('?')).collect();
    let mut text_times = Vec::new();
    let mut structured_times = Vec::new();
    for round in 0..7 {
        let order: [bool; 2] = if round % 2 == 0 {
            [false, true]
        } else {
            [true, false]
        };
        for structured in order {
            let start = Instant::now();
            let mut sink = 0usize;
            for name in &symbols {
                if structured {
                    if let Ok(answer) = msvc_structured(name) {
                        sink += answer.name.len() + usize::from(answer.structure.is_ok());
                    }
                } else if let Ok(text) = msvc(name) {
                    sink += text.len();
                }
            }
            std::hint::black_box(sink);
            let took = start.elapsed().as_secs_f64();
            if structured {
                structured_times.push(took);
            } else {
                text_times.push(took);
            }
        }
    }
    let median = |v: &mut Vec<f64>| {
        v.sort_by(f64::total_cmp);
        v[v.len() / 2]
    };
    let (t, s) = (median(&mut text_times), median(&mut structured_times));
    println!(
        "cost over {} `?` names, 7 interleaved rounds, medians: msvc {t:.3} s, msvc_structured {s:.3} s, ratio {:.3}",
        symbols.len(),
        s / t
    );
}

// ── The PDB oracle ─────────────────────────────────────────────────────────

/// What the PDB says about one function.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Truth {
    /// The calling convention, by its CodeView name.
    convention: &'static str,
    /// `LF_ARGLIST`'s count, the `...` marker (`T_NOTYPE`) included.
    parameters: usize,
    /// `Some(class)` for `LF_MFUNCTION`: the class's `.?A` unique name,
    /// demangled, keyword dropped (or its PDB name when it has none).
    class: Option<String>,
    /// `LF_MFUNCTION` with a `this` type.
    has_this: bool,
}

impl Truth {
    fn line(&self) -> String {
        format!(
            "{}\t{}\t{}\t{}",
            self.convention,
            self.parameters,
            self.class.as_deref().unwrap_or("-"),
            if self.has_this { "this" } else { "-" }
        )
    }
}

fn cv_name(cc: u8) -> &'static str {
    match cc {
        0x00 | 0x01 => "cdecl",
        0x02 | 0x03 => "pascal",
        0x04 | 0x05 => "fastcall",
        0x07 | 0x08 => "stdcall",
        0x0b => "thiscall",
        0x16 => "clrcall",
        0x18 => "vectorcall",
        _ => "other",
    }
}

fn ours_convention(cc: CallingConvention) -> &'static str {
    match cc {
        CallingConvention::Cdecl => "cdecl",
        CallingConvention::Pascal => "pascal",
        CallingConvention::Fastcall => "fastcall",
        CallingConvention::Stdcall => "stdcall",
        CallingConvention::Thiscall => "thiscall",
        CallingConvention::Clrcall => "clrcall",
        CallingConvention::Vectorcall => "vectorcall",
        _ => "other",
    }
}

fn strip_keyword(s: &str) -> String {
    for k in ["class ", "struct ", "union ", "enum "] {
        if let Some(rest) = s.strip_prefix(k) {
            return rest.to_string();
        }
    }
    s.to_string()
}

fn class_name(finder: &pdb::TypeFinder<'_>, index: pdb::TypeIndex) -> String {
    match finder.find(index).and_then(|t| t.parse()) {
        Ok(pdb::TypeData::Class(c)) => match c.unique_name {
            Some(unique) => msvc(&unique.to_string())
                .map(|s| strip_keyword(&s))
                .unwrap_or_else(|_| c.name.to_string().into_owned()),
            None => c.name.to_string().into_owned(),
        },
        Ok(pdb::TypeData::Union(u)) => match u.unique_name {
            Some(unique) => msvc(&unique.to_string())
                .map(|s| strip_keyword(&s))
                .unwrap_or_else(|_| u.name.to_string().into_owned()),
            None => u.name.to_string().into_owned(),
        },
        other => format!("<type {index:?}: {other:?}>"),
    }
}

fn arguments(finder: &pdb::TypeFinder<'_>, list: pdb::TypeIndex) -> Option<usize> {
    match finder.find(list).and_then(|t| t.parse()) {
        Ok(pdb::TypeData::ArgumentList(a)) => Some(a.arguments.len()),
        _ => None,
    }
}

/// The joined rows of one PDB: mangled public name, and what its
/// procedure's type record says. Only an address that holds exactly one
/// public symbol and exactly one procedure is joined: identical-code
/// folding puts several functions at one address, and the procedure found
/// there is then one of them, not necessarily the public's.
fn pdb_rows(path: &Path) -> Result<Vec<(String, Truth, String)>, String> {
    use pdb::FallibleIterator;
    let file = std::fs::File::open(path).map_err(|e| e.to_string())?;
    let mut pdb = pdb::PDB::open(file).map_err(|e| e.to_string())?;
    let mut publics: BTreeMap<(u16, u32), Vec<String>> = BTreeMap::new();
    let globals = pdb.global_symbols().map_err(|e| e.to_string())?;
    let mut iter = globals.iter();
    while let Ok(Some(symbol)) = iter.next() {
        if let Ok(pdb::SymbolData::Public(p)) = symbol.parse() {
            publics
                .entry((p.offset.section, p.offset.offset))
                .or_default()
                .push(p.name.to_string().into_owned());
        }
    }
    let tpi = pdb.type_information().map_err(|e| e.to_string())?;
    let mut finder = tpi.finder();
    let mut types = tpi.iter();
    while let Ok(Some(_)) = types.next() {
        finder.update(&types);
    }
    let dbi = pdb.debug_information().map_err(|e| e.to_string())?;
    let mut modules = dbi.modules().map_err(|e| e.to_string())?;
    // Per address: each procedure's record (if its type reads) and its name.
    type AtAddress = Vec<Option<(Truth, String)>>;
    let mut procedures: BTreeMap<(u16, u32), AtAddress> = BTreeMap::new();
    while let Ok(Some(module)) = modules.next() {
        let Ok(Some(info)) = pdb.module_info(&module) else {
            continue;
        };
        let Ok(mut symbols) = info.symbols() else {
            continue;
        };
        while let Ok(Some(symbol)) = symbols.next() {
            let Ok(pdb::SymbolData::Procedure(proc_)) = symbol.parse() else {
                continue;
            };
            let truth = match finder.find(proc_.type_index).and_then(|t| t.parse()) {
                Ok(pdb::TypeData::Procedure(p)) => {
                    arguments(&finder, p.argument_list).map(|n| Truth {
                        convention: cv_name(p.attributes.calling_convention()),
                        parameters: n,
                        class: None,
                        has_this: false,
                    })
                }
                Ok(pdb::TypeData::MemberFunction(m)) => {
                    arguments(&finder, m.argument_list).map(|n| Truth {
                        convention: cv_name(m.attributes.calling_convention()),
                        parameters: n,
                        class: Some(class_name(&finder, m.class_type)),
                        has_this: m.this_pointer_type.is_some(),
                    })
                }
                _ => None,
            };
            procedures
                .entry((proc_.offset.section, proc_.offset.offset))
                .or_default()
                .push(truth.map(|t| (t, proc_.name.to_string().into_owned())));
        }
    }
    let mut rows = Vec::new();
    let (mut folded, mut mangled_publics) = (0usize, 0usize);
    for (address, names) in &publics {
        let Some(procs) = procedures.get(address) else {
            continue;
        };
        if !names.iter().any(|n| n.starts_with('?')) {
            continue;
        }
        mangled_publics += 1;
        match (names.as_slice(), procs.as_slice()) {
            ([name], [Some((truth, proc_name))]) if name.starts_with('?') => {
                rows.push((name.clone(), truth.clone(), proc_name.clone()));
            }
            _ => folded += 1,
        }
    }
    eprintln!(
        "{}: {} addresses with a public, {} procedure addresses, {mangled_publics} `?` publics at a procedure's address, {folded} of them shared (folded code, left out), {} joined",
        path.display(),
        publics.len(),
        procedures.len(),
        rows.len()
    );
    Ok(rows)
}

/// What the structure says, in the truth's terms; `Err` is why there is
/// none.
fn ours(mangled: &str) -> Result<Truth, String> {
    let answer = msvc_structured(mangled).map_err(|e| format!("refused: {e}"))?;
    match answer.structure {
        Ok(MsvcSymbol::Function(f)) => Ok(Truth {
            convention: ours_convention(f.signature.calling_convention),
            parameters: f.signature.parameters.len() + usize::from(f.signature.variadic),
            class: f.this_class().as_ref().map(ToString::to_string),
            has_this: f.class.member.is_some_and(|m| m.kind != MemberKind::Static),
        }),
        Ok(_) => Err("not a function".into()),
        Err(refusal) => Err(format!("no structure: {refusal}")),
    }
}

fn pdb_oracle(pdbs: &[PathBuf], sample: Option<&Path>, sample_size: usize) {
    let mut rows = BTreeMap::new();
    let mut proc_names: BTreeMap<String, String> = BTreeMap::new();
    // A name joined in two PDBs (the same function built into two images):
    // the first PDB's row is kept; how many there were, and how many of
    // them the second PDB's record disagreed with, are reported.
    let (mut collisions, mut collisions_differ) = (0usize, Vec::new());
    for path in pdbs {
        match pdb_rows(path) {
            Ok(r) => {
                for (mangled, truth, proc_name) in r {
                    match rows.entry(mangled.clone()) {
                        std::collections::btree_map::Entry::Vacant(v) => {
                            v.insert(truth);
                            proc_names.insert(mangled, proc_name);
                        }
                        std::collections::btree_map::Entry::Occupied(o) => {
                            collisions += 1;
                            if *o.get() != truth {
                                collisions_differ.push(format!(
                                    "{mangled}\n      kept: {}\n      {}: {}",
                                    o.get().line(),
                                    path.display(),
                                    truth.line()
                                ));
                            }
                        }
                    }
                }
            }
            Err(e) => eprintln!("{}: {e}", path.display()),
        }
    }
    println!(
        "names joined in more than one PDB: {collisions}, of which the records differ: {}",
        collisions_differ.len()
    );
    for line in collisions_differ.iter().take(8) {
        println!("    {line}");
    }
    // The procedure's own name in the PDB against the structure's qualified
    // name, both with their keywords and blanks taken out (the PDB writes
    // `std::vector<int,std::allocator<int> >`, the structure `class
    // std::vector<int,class std::allocator<int> >`).
    let squeeze = |s: &str| {
        let mut s = s.to_string();
        for keyword in ["class ", "struct ", "union ", "enum "] {
            s = s.replace(keyword, "");
        }
        s.chars().filter(|c| !c.is_whitespace()).collect::<String>()
    };
    let (mut names_compared, mut names_agree, mut name_differ) = (0usize, 0usize, Vec::new());
    for (mangled, proc_name) in &proc_names {
        let Ok(Ok(MsvcSymbol::Function(f))) = msvc_structured(mangled).map(|a| a.structure) else {
            continue;
        };
        names_compared += 1;
        // A conversion operator's type is its return type, which a name
        // printed on its own does not have.
        let mut ours = f.name.to_string();
        if ours.ends_with("operator ")
            && let Some(target) = &f.signature.return_type
        {
            ours.push_str(&target.to_string());
        }
        if squeeze(&ours) == squeeze(proc_name) {
            names_agree += 1;
        } else {
            name_differ.push(format!(
                "{mangled}\n      pdb:  {proc_name}\n      rdex: {ours}"
            ));
        }
    }
    // A symbol template argument (`$1?x@@…`) is `&x` in the PDB's name and
    // `&int x` (or the whole signature) in the text: a spelling, counted
    // apart from the rest.
    // A scope inside a function (`?1??f@@…`) is `` `f'::`2' `` in the
    // PDB's name and the function's whole signature in the text: a spelling
    // too.
    let (symbol_args, rest): (Vec<&String>, Vec<&String>) = name_differ
        .iter()
        .partition(|line| line.contains("$1?") || line.contains("$E?") || line.contains("$H?"));
    let (local_scopes, other): (Vec<&String>, Vec<&String>) = rest
        .into_iter()
        .partition(|line| line.contains("@?1??") || line.contains("@?2??"));
    println!(
        "procedure names against the structure's qualified name: {names_agree} of {names_compared} agree (keywords and blanks aside); differ in spelling only: {} where a symbol template argument is spelled (PDB `&x`, text `&int x`), {} where a local scope is (PDB `` `f'::`2' ``, text the function's signature); {} otherwise",
        symbol_args.len(),
        local_scopes.len(),
        other.len()
    );
    for line in other.iter().take(12) {
        println!("    {line}");
    }
    let (mut agree_cc, mut agree_n, mut agree_class, mut agree_this, mut compared) =
        (0, 0, 0, 0, 0);
    let mut no_structure = 0usize;
    let mut disagreements: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (mangled, truth) in &rows {
        let ours = match ours(mangled) {
            Ok(o) => o,
            Err(why) => {
                no_structure += 1;
                disagreements
                    .entry(format!(
                        "no structure: {}",
                        why.split(':').next().unwrap_or("")
                    ))
                    .or_default()
                    .push(format!("{mangled}\t{why}"));
                continue;
            }
        };
        compared += 1;
        let mut differ = Vec::new();
        if ours.convention == truth.convention {
            agree_cc += 1;
        } else {
            differ.push("convention");
        }
        if ours.parameters == truth.parameters {
            agree_n += 1;
        } else {
            differ.push("parameters");
        }
        if ours.class == truth.class {
            agree_class += 1;
        } else {
            differ.push("class");
        }
        if ours.has_this == truth.has_this {
            agree_this += 1;
        } else {
            differ.push("this");
        }
        if !differ.is_empty() {
            disagreements
                .entry(differ.join("+"))
                .or_default()
                .push(format!(
                    "{mangled}\n      pdb:  {}\n      rdex: {}\n      text: {}",
                    truth.line(),
                    ours.line(),
                    msvc(mangled).unwrap_or_default()
                ));
        }
    }
    println!(
        "PDB oracle: {} joined functions; {compared} with a structure ({no_structure} without); agreement: convention {agree_cc}, parameter count {agree_n}, class {agree_class}, has-this {agree_this}",
        rows.len()
    );
    for (kind, list) in &disagreements {
        println!("  {} {kind}", list.len());
        for line in list.iter().take(8) {
            println!("    {line}");
        }
    }
    if let Some(path) = sample {
        // Every disagreement; then the rare shapes (not cdecl, more than six
        // parameters, a static member), spread over them, to half the
        // sample; then the rest, spread.
        let differs = |m: &str, t: &Truth| ours(m).as_ref() != Ok(t);
        let rare = |t: &Truth| {
            t.convention != "cdecl" || t.parameters > 6 || (t.class.is_some() && !t.has_this)
        };
        let mut chosen: Vec<(&String, &Truth)> =
            rows.iter().filter(|(m, t)| differs(m, t)).collect();
        let rare_rows: Vec<_> = rows
            .iter()
            .filter(|(m, t)| !differs(m, t) && rare(t))
            .collect();
        let want = (sample_size / 2).saturating_sub(chosen.len());
        chosen.extend(spread(rare_rows, want));
        let rest: Vec<_> = rows
            .iter()
            .filter(|(m, t)| !differs(m, t) && !rare(t))
            .collect();
        let want = sample_size.saturating_sub(chosen.len());
        chosen.extend(spread(rest, want));
        chosen.sort_by_key(|(m, _)| *m);
        let mut out = String::from(
            "# mangled\tconvention\tparameters\tclass\tthis: the PDB's LF_PROCEDURE/LF_MFUNCTION record of the procedure at the public symbol's address (written by examples/demangle_sig_eval.rs --write-sample)\n",
        );
        for (m, t) in chosen {
            out.push_str(&format!("{m}\t{}\n", t.line()));
        }
        std::fs::write(path, out).expect("write the sample");
        println!("wrote {}", path.display());
    }
}

/// `want` items of `list`, spread evenly over it.
fn spread<T>(list: Vec<T>, want: usize) -> Vec<T> {
    let step = (list.len() / want.max(1)).max(1);
    list.into_iter().step_by(step).take(want).collect()
}
