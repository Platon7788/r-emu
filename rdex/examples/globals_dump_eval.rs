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
//!
//! # Injections (task K3h, `--inject <kind>`)
//!
//! Each makes one known defect in a copy of the real input and reports what
//! the data map said of it, by code, so `corpus-check --inject` can hold
//! the map to reporting it rather than accepting it silently:
//!
//! * `vptr-word`: in a copy of the dump, the first word of a class global
//!   the clean map holds `Observed` is overwritten with the address point
//!   of another class's vtable; the copy is read as the original is, and
//!   its `globals-dump` line follows (`pe0252` must count it);
//! * `pogo-range`: in a copy of the module's file, the POGO record of the
//!   CRT group that opens a table the clean map found (`.CRT$XCA`, else
//!   `.CRT$XIA`) is moved by one slot; the file door maps it;
//! * `crt-bracket`: in a copy of the module's file, that table's opening
//!   null bracket is moved one slot up (the word at its start takes its
//!   first entry, which becomes null); the file door maps it.
//!
//! Each prints `inject\t<kind>\tmade\t...` with the counts, or
//! `inject\t<kind>\tskipped\t<why>` when the input has nothing to inject
//! into (a `/GR-` leg has no class global; a leg whose map found no
//! table has no bracket to move).

#[path = "../tests/class_witness/eval.rs"]
#[allow(dead_code)]
mod eval;

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use rdex::MinidumpLoader;
use rdex::data_map::{
    AtexitSource, CrtTableKind, DataItem, DataMap, DataMapInputs, DataMapOptions, GlobalType,
    ItemKind, ValueOrigin, data_map, data_map_of_dump_module,
};
use rdex::dump_heap::{HeapWalkOptions, walk_dump_heaps};
use rdex::minidump_modules::DiskImageOutcome;
use rdex::objects::{CensusOptions, census_of_dump};
use rdex::parsed_image::ParsedImage;
use rdex::pe_debug::read_pe_debug_directory_typed;
use rdex::pe_image::PeImage;
use rdex::virtual_calls::ClassKey;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut dump = None;
    let mut truth = None;
    let mut module = None;
    let mut label = None;
    let mut inject = None;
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
            "--inject" => inject = Some(value),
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
    match run(&dump, &truth, &module, &label, inject.as_deref()) {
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

fn run(
    dump: &Path,
    truth: &Path,
    module: &str,
    label: &str,
    inject: Option<&str>,
) -> Result<String, String> {
    let truth_text =
        std::fs::read_to_string(truth).map_err(|e| format!("{}: {e}", truth.display()))?;
    let truth = eval::Truth::parse(&truth_text)?;
    match inject {
        None => evaluate(dump, &truth, module, label).map(|e| e.text),
        Some("vptr-word") => inject_vptr_word(dump, &truth, module, label),
        Some(kind @ ("pogo-range" | "crt-bracket")) => {
            inject_file(kind, dump, &truth, module, label)
        }
        Some(other) => Err(format!(
            "--inject {other}: one of vptr-word, pogo-range, crt-bracket"
        )),
    }
}

/// One evaluation: the printed counts, and what an injection reads of it.
struct Evaluated {
    text: String,
    map: DataMap,
    base: u64,
    width: usize,
    /// The module's file, when the dump door found it.
    file: Option<PathBuf>,
}

fn evaluate(
    dump: &Path,
    truth: &eval::Truth,
    module: &str,
    label: &str,
) -> Result<Evaluated, String> {
    let loader = MinidumpLoader::load(dump)
        .map(|loader| {
            loader.with_disk_images(rdex::minidump_modules::DiskImageOptions::searching())
        })
        .map_err(|e| format!("{e:#}"))?;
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
    let base = set_module.base;
    #[expect(
        deprecated,
        reason = "the deprecated old view, held to what it answered (task ARCH-AUDIT-2a1)"
    )]
    let disk = loader.memory_with_disk_images();
    let width = match disk.disk_image(base) {
        Some(image) if !image.is_64_bit() => 4,
        Some(_) => 8,
        None => {
            if base > u64::from(u32::MAX) {
                8
            } else {
                4
            }
        }
    };
    let file = match disk.disk_image_outcome(base) {
        Some(DiskImageOutcome::Found { path, .. }) => Some(path.clone()),
        _ => None,
    };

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
    Ok(Evaluated {
        text: out,
        map,
        base,
        width,
        file,
    })
}

/// The class a class global's claim names, as text.
fn class_of(item: &DataItem) -> Option<&str> {
    match &item.kind {
        ItemKind::Global {
            ty: GlobalType::Class { class, .. },
            ..
        } => Some(class.name.as_str()),
        _ => None,
    }
}

/// `vptr-word`: see the module documentation.
fn inject_vptr_word(
    dump: &Path,
    truth: &eval::Truth,
    module: &str,
    label: &str,
) -> Result<String, String> {
    let clean = evaluate(dump, truth, module, label)?;
    let Some(global) = clean
        .map
        .walk()
        .find(|i| class_of(i).is_some() && i.tier.name() == "observed")
    else {
        return Ok("inject\tvptr-word\tskipped\tno class global is Observed\n".to_string());
    };
    let class = class_of(global).unwrap_or_default();
    let Some(point) = clean.map.walk().find_map(|i| match &i.kind {
        ItemKind::VTable {
            class: Some(other), ..
        } if other.name != class => i.address_point(),
        _ => None,
    }) else {
        return Ok("inject\tvptr-word\tskipped\tno vtable of another class\n".to_string());
    };
    let mut bytes = std::fs::read(dump).map_err(|e| format!("{}: {e}", dump.display()))?;
    let at = clean.base + u64::from(global.start);
    let value = clean.base + u64::from(point);
    let Some(offset) = file_offset_of(&bytes, at) else {
        return Ok("inject\tvptr-word\tskipped\tthe global's word is not captured\n".to_string());
    };
    let word = &value.to_le_bytes()[..clean.width];
    bytes
        .get_mut(offset..offset + clean.width)
        .ok_or("the global's word runs past the dump")?
        .copy_from_slice(word);
    let copy = std::env::temp_dir().join(format!("globals-inject-vptr-{}.dmp", std::process::id()));
    std::fs::write(&copy, &bytes).map_err(|e| format!("{}: {e}", copy.display()))?;
    let injected = evaluate(&copy, truth, module, label);
    let _ = std::fs::remove_file(&copy);
    let injected = injected?;
    Ok(format!(
        "inject\tvptr-word\tmade\tclass-global-overwritten-with-another-class-vtable\n{}",
        injected.text
    ))
}

/// `pogo-range` and `crt-bracket`: see the module documentation.
fn inject_file(
    kind: &str,
    dump: &Path,
    truth: &eval::Truth,
    module: &str,
    label: &str,
) -> Result<String, String> {
    let clean = evaluate(dump, truth, module, label)?;
    let Some(path) = &clean.file else {
        return Ok(format!(
            "inject\t{kind}\tskipped\tthe dump door found no file for the module\n"
        ));
    };
    let file = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    // Each map's `PE0246` and `PE0248` counts and its CRT tables.
    type Tables = Vec<(CrtTableKind, u32, u32, &'static str)>;
    let pe0248 = |file: &[u8]| -> Result<((usize, usize), Tables), String> {
        let image = PeImage::load(file).map_err(|e| format!("{e:#}"))?;
        let map = data_map(
            &ParsedImage::new(&image),
            &DataMapInputs::new(),
            &DataMapOptions::new(),
        )
        .map_err(|_| "cancelled".to_string())?;
        let tables = map
            .crt_tables()
            .found
            .iter()
            .map(|t| (t.kind, t.start, t.end, t.tier.name()))
            .collect();
        let count = |code: &str| map.diagnostics().by_code(code).len();
        Ok(((count("PE0246"), count("PE0248")), tables))
    };
    let ((before_46, before), tables) = pe0248(&file)?;
    let Some(&(table_kind, start, end, tier)) = tables
        .iter()
        .find(|t| t.0 == CrtTableKind::CxxInit)
        .or_else(|| tables.iter().find(|t| t.0 == CrtTableKind::CInit))
    else {
        return Ok(format!(
            "inject\t{kind}\tskipped\tthe file door found no __xc or __xi table\n"
        ));
    };
    let w = clean.width as u32;
    let mut patched = file.clone();
    let made = match kind {
        "pogo-range" => {
            let letter = if table_kind == CrtTableKind::CxxInit {
                'C'
            } else {
                'I'
            };
            let opening = format!(".CRT$X{letter}A");
            let image = PeImage::load(&file).map_err(|e| format!("{e:#}"))?;
            let entries = read_pe_debug_directory_typed(&image).map_err(|e| e.to_string())?;
            let Some(pogo) = entries.iter().find(|e| e.kind == 13) else {
                return Ok(format!("inject\t{kind}\tskipped\tno POGO entry\n"));
            };
            match pogo_record(&file, pogo.file_offset, pogo.size, &opening, start) {
                Some(at) => {
                    let moved = start + w;
                    patched[at..at + 4].copy_from_slice(&moved.to_le_bytes());
                    format!("{opening}-moved-one-slot")
                }
                None => {
                    return Ok(format!(
                        "inject\t{kind}\tskipped\tno POGO record {opening} at the table's start\n"
                    ));
                }
            }
        }
        _ => {
            let (Some(open), Some(first)) =
                (raw_offset(&file, start), raw_offset(&file, start + w))
            else {
                return Ok(format!(
                    "inject\t{kind}\tskipped\tthe table's words are not in the file\n"
                ));
            };
            let w = w as usize;
            if end - start < 2 * w as u32 {
                return Ok(format!(
                    "inject\t{kind}\tskipped\tthe table holds no entry\n"
                ));
            }
            let entry = patched[first..first + w].to_vec();
            patched[open..open + w].copy_from_slice(&entry);
            patched[first..first + w].fill(0);
            "opening-bracket-moved-one-slot".to_string()
        }
    };
    let ((after_46, after), tables_after) = pe0248(&patched)?;
    let picked = tables_after
        .iter()
        .any(|t| t.0 == table_kind && (t.1, t.2) != (start, end));
    let tier_after = tables_after
        .iter()
        .find(|t| t.0 == table_kind && (t.1, t.2) == (start, end))
        .map_or("none", |t| t.3);
    Ok(format!(
        "inject\t{kind}\tmade\t{made}\tclean-pe0246={before_46}\tpe0246={after_46}\tclean-pe0248={before}\tpe0248={after}\tpicked-other-bounds={picked}\ttier={tier}->{tier_after}\n"
    ))
}

/// The file offset of the RVA field of the POGO record named `name` at
/// `rva`, in the payload at `offset..offset + size` of `file`.
fn pogo_record(file: &[u8], offset: u32, size: u32, name: &str, rva: u32) -> Option<usize> {
    let start = offset as usize;
    let payload = file.get(start..start.checked_add(size as usize)?)?;
    let mut at = 4;
    while at + 8 < payload.len() {
        let record_rva = u32::from_le_bytes(payload[at..at + 4].try_into().ok()?);
        let text = &payload[at + 8..];
        let len = text.iter().position(|&b| b == 0)?;
        if record_rva == rva && &text[..len] == name.as_bytes() {
            return Some(start + at);
        }
        at = (at + 8 + len + 1).next_multiple_of(4);
    }
    None
}

/// The file offset of `rva`, from the section table.
fn raw_offset(file: &[u8], rva: u32) -> Option<usize> {
    let u16_at = |at: usize| Some(u16::from_le_bytes(file.get(at..at + 2)?.try_into().ok()?));
    let u32_at = |at: usize| Some(u32::from_le_bytes(file.get(at..at + 4)?.try_into().ok()?));
    let nt = u32_at(0x3c)? as usize;
    let count = usize::from(u16_at(nt + 6)?);
    let optional = usize::from(u16_at(nt + 20)?);
    let table = nt + 24 + optional;
    for i in 0..count {
        let h = table + 40 * i;
        let (va, raw_size, raw) = (u32_at(h + 12)?, u32_at(h + 16)?, u32_at(h + 20)?);
        if rva >= va && rva - va < raw_size {
            return Some((raw + (rva - va)) as usize);
        }
    }
    None
}

/// The file offset of the dump's captured byte at `va`: the memory list
/// (type 5) or the full-memory list (type 9).
fn file_offset_of(dump: &[u8], va: u64) -> Option<usize> {
    let u32_at = |at: usize| Some(u32::from_le_bytes(dump.get(at..at + 4)?.try_into().ok()?));
    let u64_at = |at: usize| Some(u64::from_le_bytes(dump.get(at..at + 8)?.try_into().ok()?));
    let streams = u32_at(8)? as usize;
    let directory = u32_at(12)? as usize;
    for k in 0..streams.min(1 << 16) {
        let entry = directory + 12 * k;
        let (kind, rva) = (u32_at(entry)?, u32_at(entry + 8)? as usize);
        match kind {
            5 => {
                let n = u32_at(rva)? as usize;
                for i in 0..n.min(1 << 20) {
                    let d = rva + 4 + 16 * i;
                    let (start, size, data) =
                        (u64_at(d)?, u64::from(u32_at(d + 8)?), u32_at(d + 12)?);
                    if start <= va && va < start.saturating_add(size) {
                        return usize::try_from(u64::from(data) + (va - start)).ok();
                    }
                }
            }
            9 => {
                let n = u64_at(rva)?;
                let mut data = u64_at(rva + 8)?;
                for i in 0..usize::try_from(n.min(1 << 20)).ok()? {
                    let d = rva + 16 + 16 * i;
                    let (start, size) = (u64_at(d)?, u64_at(d + 8)?);
                    if start <= va && va < start.saturating_add(size) {
                        return usize::try_from(data + (va - start)).ok();
                    }
                    data = data.checked_add(size)?;
                }
            }
            _ => {}
        }
    }
    None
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
