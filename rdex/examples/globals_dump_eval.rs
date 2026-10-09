//! The globals witness in a dump (task K3g): the data map of one module of a
//! dump, with the dump's object census joined, judged against the module's
//! PDB truth (`examples/class_eval.rs --extract`).
//!
//! ```text
//! cargo run --release -p rdex --example globals_dump_eval -- \
//!     --dump <file.dmp> --truth <truth.tsv> --module <file name> [--label <cell>]
//! ```
//!
//! Prints one `globals-dump` line of counts (tab separated, `key=value`):
//!
//! * `claims`: the class globals and class arrays the map names, at any
//!   tier; `observed`: those at `Observed`; `right`: those whose class is the
//!   truth's at their RVA; `wrong`: a claim at an RVA where the truth names
//!   another class, or no class; `contested`: items the census join made
//!   contested (`PE0252` from the dump);
//! * `pe0252`, `pe0254`, `pe0255`, `pe0259`, `pe0261`: the diagnostics of
//!   each code;
//! * `onexit`: the registrations decoded from the dump's onexit table,
//!   `found/truth`, and `onexit-wrong`: decoded functions the truth does not
//!   register;
//! * `values`: the `ValueOrigin` of every item at every level, counted.
//!
//! then a `WRONG` line per wrong claim. `GLOBALS_DUMP_EVAL_DIAGNOSTICS=1`
//! also prints, on stderr, the map's dump-door diagnostics, its certified
//! CRT functions, its onexit table items and its `atexit` registrations;
//! `GLOBALS_DUMP_EVAL_AT=<rva hex>` the items holding that RVA. `cargo xtask corpus-check` runs it on
//! each globals cell of the dump corpus and holds the counts to the rules in
//! `xtask/src/corpus/globals.rs`. Counts only: no address of the process.

#[path = "../tests/class_witness/eval.rs"]
#[allow(dead_code)]
mod eval;

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::process::ExitCode;

use rdex::MinidumpLoader;
use rdex::data_map::{
    AtexitSource, DataMapOptions, GlobalType, ItemKind, ValueOrigin, data_map_of_dump_module,
};
use rdex::dump_heap::{HeapWalkOptions, walk_dump_heaps};
use rdex::objects::{CensusOptions, census_of_dump};
use rdex::virtual_calls::ClassKey;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut dump = None;
    let mut truth = None;
    let mut module = None;
    let mut label = None;
    let mut i = 0;
    while i < args.len() {
        let Some(value) = args.get(i + 1).cloned() else {
            eprintln!("globals_dump_eval: `{}` needs a value", args[i]);
            return ExitCode::from(2);
        };
        match args[i].as_str() {
            "--dump" => dump = Some(PathBuf::from(value)),
            "--truth" => truth = Some(PathBuf::from(value)),
            "--module" => module = Some(value),
            "--label" => label = Some(value),
            other => {
                eprintln!("globals_dump_eval: unknown argument `{other}`");
                return ExitCode::from(2);
            }
        }
        i += 2;
    }
    let (Some(dump), Some(truth), Some(module)) = (dump, truth, module) else {
        eprintln!("globals_dump_eval: --dump, --truth and --module are required");
        return ExitCode::from(2);
    };
    let label = label.unwrap_or_else(|| dump.display().to_string());
    match run(&dump, &truth, &module, &label) {
        Ok(text) => {
            print!("{text}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("globals_dump_eval: {label}: {e}");
            ExitCode::from(1)
        }
    }
}

fn run(dump: &PathBuf, truth: &PathBuf, module: &str, label: &str) -> Result<String, String> {
    let truth_text =
        std::fs::read_to_string(truth).map_err(|e| format!("{}: {e}", truth.display()))?;
    let truth = eval::Truth::parse(&truth_text)?;
    let loader = MinidumpLoader::load(dump).map_err(|e| format!("{e:#}"))?;
    let set = loader.module_set().map_err(|e| format!("{e:#}"))?;
    let wanted = module.to_ascii_lowercase();
    let set_module = set
        .modules
        .iter()
        .find(|m| {
            m.name.as_ref().is_some_and(|n| {
                let lower = n.text.to_ascii_lowercase();
                lower.rsplit(['\\', '/']).next() == Some(wanted.as_str())
            })
        })
        .ok_or_else(|| format!("no module named {module} in the dump"))?;
    let heaps = walk_dump_heaps(&loader, &HeapWalkOptions::new()).map_err(|e| format!("{e:?}"))?;
    let census =
        census_of_dump(&loader, &heaps, &CensusOptions::new()).map_err(|e| format!("{e:?}"))?;
    let name = dump
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let options = DataMapOptions::new().dump_identity(name, "unspecified");
    let map = data_map_of_dump_module(&loader, set_module, Some(&census), &options)
        .map_err(|_| "cancelled".to_string())?;

    // The truth's class per global, and each class array's element class.
    let truth_classes: BTreeMap<u32, String> = truth
        .data
        .gdata
        .iter()
        .filter(|d| matches!(d.kind.as_str(), "global-class" | "global-class-array"))
        .filter_map(|d| Some((d.rva, d.class.clone()?)))
        .collect();
    let mut claims = 0usize;
    let mut observed = 0usize;
    let mut right = 0usize;
    let mut wrong = Vec::new();
    let mut contested = 0usize;
    let mut values: BTreeMap<&'static str, usize> = BTreeMap::new();
    for item in map.walk() {
        *values.entry(origin_name(item.value)).or_default() += 1;
        if item
            .contested
            .iter()
            .any(|c| c.code == Some("PE0252") && c.tier.name() == "observed")
        {
            contested += 1;
        }
        let ItemKind::Global {
            ty: GlobalType::Class { class, .. } | GlobalType::ClassArray { class, .. },
            ..
        } = &item.kind
        else {
            continue;
        };
        claims += 1;
        let key = match &class.key {
            Some(ClassKey::RttiName(raw)) => eval::class_key_of_unique(raw),
            _ => eval::squeeze(&class.name),
        };
        let is_right = truth_classes.get(&item.start) == Some(&key);
        if is_right {
            right += 1;
            if item.tier.name() == "observed" {
                observed += 1;
            }
        } else {
            wrong.push(format!(
                "WRONG\t{label}\trva={:#x}\tclaim={key}\ttruth={}\ttier={}",
                item.start,
                truth_classes.get(&item.start).map_or("-", String::as_str),
                item.tier.name()
            ));
        }
    }
    let mut codes: BTreeMap<&str, usize> = BTreeMap::new();
    for entry in &map.diagnostics().entries {
        *codes.entry(entry.code).or_default() += 1;
    }
    let truth_atexit: BTreeSet<u32> = truth.data.atexits.iter().map(|(f, _, _)| *f).collect();
    let decoded: Vec<u32> = map
        .atexit()
        .iter()
        .filter(|r| matches!(r.source, AtexitSource::DumpTable { .. }))
        .map(|r| r.function)
        .collect();
    let onexit_right = decoded.iter().filter(|f| truth_atexit.contains(f)).count();
    let onexit_wrong = decoded.len() - onexit_right;
    let code = |c: &str| codes.get(c).copied().unwrap_or(0);
    let mut out = format!(
        "globals-dump\t{label}\tclaims={claims}\tobserved={observed}\tright={right}\twrong={}\tcontested={contested}\tpe0252={}\tpe0254={}\tpe0255={}\tpe0259={}\tpe0261={}\tonexit={onexit_right}/{}\tonexit-wrong={onexit_wrong}\tvalues={}\n",
        wrong.len(),
        code("PE0252"),
        code("PE0254"),
        code("PE0255"),
        code("PE0259"),
        code("PE0261"),
        truth_atexit.len(),
        values
            .iter()
            .map(|(k, v)| format!("{k}:{v}"))
            .collect::<Vec<_>>()
            .join(",")
    );
    for line in wrong {
        out.push_str(&line);
        out.push('\n');
    }
    if std::env::var_os("GLOBALS_DUMP_EVAL_DIAGNOSTICS").is_some() {
        for wrapper in &map.crt_tables().wrappers {
            eprintln!(
                "{label}: wrapper {:#x} {:?} {}",
                wrapper.function,
                wrapper.role,
                wrapper.tier.name()
            );
        }
        for item in map.walk() {
            if matches!(
                item.kind,
                ItemKind::Global {
                    ty: GlobalType::OnexitTable,
                    ..
                }
            ) {
                eprintln!(
                    "{label}: onexit table item {:#x}..{:#x} {}",
                    item.start,
                    item.end,
                    item.tier.name()
                );
            }
        }
        if let Ok(at) = std::env::var("GLOBALS_DUMP_EVAL_AT")
            && let Ok(rva) = u32::from_str_radix(at.trim_start_matches("0x"), 16)
        {
            for item in map.item_at(rva) {
                eprintln!(
                    "{label}: at {rva:#x}: {:#x}..{:#x} {:?} {} {:?} {:x?}",
                    item.start,
                    item.end,
                    item.kind,
                    item.tier.name(),
                    item.value,
                    item.current.as_ref().map(|c| &c.bytes)
                );
            }
        }
        for registration in map.atexit() {
            eprintln!(
                "{label}: atexit {:#x} {:?} {}",
                registration.function,
                registration.source,
                registration.tier.name()
            );
        }
        for entry in &map.diagnostics().entries {
            if matches!(
                entry.code,
                "PE0252" | "PE0254" | "PE0255" | "PE0259" | "PE0261"
            ) {
                eprintln!("{label}: {entry}");
            }
        }
    }
    Ok(out)
}

fn origin_name(origin: ValueOrigin) -> &'static str {
    match origin {
        ValueOrigin::File => "file",
        ValueOrigin::ZeroFill => "zero-fill",
        ValueOrigin::DumpEqualsFile => "dump-equals-file",
        ValueOrigin::DumpDiffers => "dump-differs",
        ValueOrigin::NotCaptured => "not-captured",
        ValueOrigin::Memory => "memory",
        _ => "other",
    }
}
