//! X86-FINALLY: the six SysWOW64 images against their PDBs. Runs the
//! library map (x86 discovery on and off) and the laboratory variants, and
//! prints per-image precision and recall at start plus an attribution of
//! every DirectCall-only start that is not a PDB function.
//! Arguments: `<out.jsonl> [image ...]`; the PDBs come from the symbol store.
#[cfg(all(feature = "pdb-symbols", feature = "serde"))]
#[rustfmt::skip]
#[allow(dead_code)]
#[path = "funcpeval/x86_recall.rs"]
mod x86_recall;
#[cfg(all(feature = "pdb-symbols", feature = "serde"))]
#[rustfmt::skip]
#[allow(dead_code, clippy::type_complexity)]
#[path = "funcpeval/x86_recall_fin.rs"]
mod x86_recall_fin;

#[cfg(all(feature = "pdb-symbols", feature = "serde"))]
#[path = "../tests/symbol_store/mod.rs"]
mod symbol_store;

#[cfg(all(feature = "pdb-symbols", feature = "serde"))]
mod eval {
    use super::{x86_recall, x86_recall_fin};
    use iced_x86::{Decoder, DecoderOptions, Formatter, Instruction, NasmFormatter};
    use pdb::FallibleIterator;
    use rdex::function_map::{Evidence, FunctionMap, FunctionMapOptions};
    use rdex::pe_image::PeImage;
    use serde_json::{Value, json};
    use std::collections::{BTreeMap, BTreeSet};
    use std::io::Write;
    use std::path::PathBuf;

    const SIX: &[&str] = &[
        "C:\\Windows\\SysWOW64\\ntdll.dll",
        "C:\\Windows\\SysWOW64\\kernelbase.dll",
        "C:\\Windows\\SysWOW64\\kernel32.dll",
        "C:\\Windows\\SysWOW64\\combase.dll",
        "C:\\Windows\\SysWOW64\\ucrtbase.dll",
        "C:\\Windows\\SysWOW64\\user32.dll",
    ];

    /// The PDB in the symbol store the host oracle reads (`RDEX_SYMBOL_STORE`
    /// or its default roots), by the image's GUID and age.
    fn store_pdb(image: &PeImage) -> anyhow::Result<PathBuf> {
        super::symbol_store::store_pdb(image).map_err(anyhow::Error::msg)
    }

    /// PDB functions as the host oracle reads them: procedures, then code
    /// publics, start -> end when stated.
    static NAMES: std::sync::Mutex<BTreeMap<u32, Vec<String>>> =
        std::sync::Mutex::new(BTreeMap::new());

    fn pdb_functions(
        path: &PathBuf,
        image: &PeImage,
    ) -> anyhow::Result<BTreeMap<u32, Option<u32>>> {
        let mut pdb = pdb::PDB::open(std::fs::File::open(path)?)?;
        let address_map = pdb.address_map()?;
        let mut publics: BTreeMap<u32, bool> = BTreeMap::new();
        let globals = pdb.global_symbols()?;
        let mut iter = globals.iter();
        while let Some(symbol) = iter.next()? {
            if let Ok(pdb::SymbolData::Public(data)) = symbol.parse()
                && let Some(rva) = data.offset.to_rva(&address_map)
            {
                *publics.entry(rva.0).or_default() |= data.code || data.function;
                NAMES
                    .lock()
                    .unwrap()
                    .entry(rva.0)
                    .or_default()
                    .push(data.name.to_string().into_owned());
            }
        }
        let dbi = pdb.debug_information()?;
        let mut modules = dbi.modules()?;
        let mut procs = BTreeMap::new();
        while let Some(module) = modules.next()? {
            if let Some(info) = pdb.module_info(&module)? {
                let mut symbols = info.symbols()?;
                while let Some(symbol) = symbols.next()? {
                    if let Ok(pdb::SymbolData::Procedure(data)) = symbol.parse()
                        && let Some(rva) = data.offset.to_rva(&address_map)
                    {
                        procs.entry(rva.0).or_insert(data.len);
                        NAMES
                            .lock()
                            .unwrap()
                            .entry(rva.0)
                            .or_default()
                            .push(format!("proc {}", data.name));
                    }
                }
            }
        }
        let mut contributions = BTreeMap::new();
        let mut list = dbi.section_contributions()?;
        while let Some(c) = list.next()? {
            if let Some(rva) = c.offset.to_rva(&address_map) {
                contributions.entry(rva.0).or_insert(c.size);
            }
        }
        let mut out = BTreeMap::new();
        for (&rva, len) in &procs {
            if image.is_code_rva(rva) {
                out.insert(rva, rva.checked_add(*len));
            }
        }
        for (&rva, &code) in &publics {
            if image.is_code_rva(rva) && code {
                out.entry(rva)
                    .or_insert_with(|| contributions.get(&rva).and_then(|s| rva.checked_add(*s)));
            }
        }
        Ok(out)
    }

    fn seed_map(map: &FunctionMap) -> anyhow::Result<FunctionMap> {
        let trace = map
            .x86_discovery_trace()
            .ok_or_else(|| anyhow::anyhow!("trace"))?;
        let mut wire = serde_json::to_value(map)?;
        wire["functions"] = json!(
            trace
                .seeds
                .iter()
                .map(|(&start, evidence)| json!({"start":start,"extent":null,"fragments":[],
                    "name":rdex::function_map::Name::Synthetic,
                    "source":rdex::function_map::NameSource::Address,
                    "aliases":[],"evidence":evidence,"code":rdex::function_map::FunctionCode::Native}))
                .collect::<Vec<_>>()
        );
        wire["candidates"] = json!([]);
        Ok(serde_json::from_value(wire)?)
    }

    fn text(image: &PeImage, at: u32, n: usize) -> String {
        let mut out = Vec::new();
        let mut cursor = at;
        let mut f = NasmFormatter::new();
        for _ in 0..n {
            let end = (cursor as usize)
                .saturating_add(15)
                .min(image.image().len());
            let Some(bytes) = image.image().get(cursor as usize..end) else {
                break;
            };
            let mut d = Decoder::with_ip(32, &bytes, u64::from(cursor), DecoderOptions::NONE);
            let i: Instruction = d.decode();
            if i.is_invalid() {
                out.push("(bad)".to_string());
                break;
            }
            let mut s = String::new();
            f.format(&i, &mut s);
            out.push(s);
            cursor += i.len() as u32;
            if matches!(i.flow_control(), iced_x86::FlowControl::Return) {
                break;
            }
        }
        out.join("; ")
    }

    struct Pr {
        classes: BTreeMap<&'static str, usize>,
        starts: usize,
        tp: usize,
        gt: usize,
    }
    impl Pr {
        fn of(starts: &BTreeSet<u32>, gt: &BTreeMap<u32, Option<u32>>) -> Self {
            let names = NAMES.lock().unwrap();
            let keys: Vec<u32> = gt.keys().copied().collect();
            let mut classes: BTreeMap<&'static str, usize> = BTreeMap::new();
            for &s in starts.iter().filter(|s| !gt.contains_key(s)) {
                let i = keys.partition_point(|&k| k <= s);
                let c = i.checked_sub(1).map(|i| keys[i]);
                let class = if names
                    .get(&s)
                    .is_some_and(|n| n.iter().any(|n| !n.starts_with("proc ")))
                {
                    "unflagged PDB public at the start"
                } else if let Some(c) = c {
                    match gt[&c] {
                        None => "after a PDB function with no stated end",
                        Some(e) if s < e => "inside a PDB function",
                        Some(_) => "outside every PDB extent",
                    }
                } else {
                    "before the first PDB function"
                };
                *classes.entry(class).or_default() += 1;
            }
            Self {
                classes,
                starts: starts.len(),
                tp: starts.iter().filter(|s| gt.contains_key(s)).count(),
                gt: gt.len(),
            }
        }
        fn json(&self) -> Value {
            json!({"starts":self.starts,"tp":self.tp,"fp":self.starts-self.tp,"gt":self.gt,
                "precision":self.tp as f64/self.starts.max(1) as f64,
                "recall":self.tp as f64/self.gt.max(1) as f64,"fp_classes":self.classes})
        }
    }

    pub fn main() -> anyhow::Result<()> {
        let args: Vec<String> = std::env::args().skip(1).collect();
        let out_path = args.first().expect("out.jsonl");
        let images: Vec<String> = if args.len() > 1 {
            args[1..].to_vec()
        } else {
            SIX.iter().map(|s| s.to_string()).collect()
        };
        let variant_names: Vec<String> = std::env::var("FIN_VARIANTS")
            .unwrap_or_else(|_| "R-inh-sb-ehu".into())
            .split(',')
            .map(str::to_string)
            .collect();
        let mut out = std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(out_path)?;
        for path in &images {
            let bytes = std::fs::read(path)?;
            let image = PeImage::load(&bytes)?;
            NAMES.lock().unwrap().clear();
            let label = path.rsplit('\\').next().unwrap_or(path).to_string();
            let gt = if std::env::var("FIN_NO_PDB").is_ok() {
                BTreeMap::new()
            } else {
                pdb_functions(&store_pdb(&image)?, &image)?
            };
            let options = FunctionMapOptions::new().with_x86_discovery_trace();
            let map = FunctionMap::of_with_type_recovery_with(&image, &options)
                .map_err(|_| anyhow::anyhow!("cancelled"))?;
            let off = FunctionMap::of_with_type_recovery_with(
                &image,
                &FunctionMapOptions::new().without_x86_discovery(),
            )
            .map_err(|_| anyhow::anyhow!("cancelled"))?;
            let starts: BTreeSet<u32> = map.functions().iter().map(|f| f.start).collect();
            let off_starts: BTreeSet<u32> = off.functions().iter().map(|f| f.start).collect();
            let seeds = seed_map(&map)?;
            let frozen_variant = x86_recall::variants()
                .into_iter()
                .find(|v| v.name == "R-inh-sb-ehu")
                .unwrap();
            let frozen = x86_recall::run(&image, &seeds, frozen_variant, &mut || false)?;
            let frozen_starts: BTreeSet<u32> = seeds
                .functions()
                .iter()
                .map(|f| f.start)
                .chain(frozen.accepted.keys().copied())
                .collect();
            let mut row = json!({"image":label,
                "library":Pr::of(&starts,&gt).json(),
                "library_off":Pr::of(&off_starts,&gt).json(),
                "frozen_lab":Pr::of(&frozen_starts,&gt).json(),
                "library_equals_frozen_lab": starts == frozen_starts,
                "off_subset_of_library": off_starts.is_subset(&starts),
                "x86_summary": map.diagnostics().by_code("PE0370").iter().map(|d| d.message.clone()).collect::<Vec<_>>()});
            // `FIN_DUMP_STARTS=<dir>`: the library's and the frozen laboratory's
            // start lists, one hex RVA per line, for a population comparison.
            if let Some(dir) = std::env::var_os("FIN_DUMP_STARTS") {
                for (kind, set) in [("library", &starts), ("frozen", &frozen_starts)] {
                    let text: String = set.iter().map(|s| format!("{s:x}\n")).collect();
                    std::fs::write(
                        std::path::Path::new(&dir).join(format!("{label}.{kind}.txt")),
                        text,
                    )?;
                }
            }
            for name in &variant_names {
                let v = x86_recall_fin::variants()
                    .into_iter()
                    .find(|v| v.name == name.as_str())
                    .ok_or_else(|| anyhow::anyhow!("no variant {name}"))?;
                let clock = std::time::Instant::now();
                let r = x86_recall_fin::run(&image, &seeds, v, &mut || false)?;
                let secs = clock.elapsed().as_secs_f64();
                let s: BTreeSet<u32> = seeds
                    .functions()
                    .iter()
                    .map(|f| f.start)
                    .chain(r.accepted.keys().copied())
                    .collect();
                let mut by_reason: BTreeMap<String, (usize, usize)> = BTreeMap::new();
                for (at, why) in &r.refused {
                    let e = by_reason.entry(why.name().to_string()).or_default();
                    if gt.contains_key(at) {
                        e.0 += 1;
                    } else {
                        e.1 += 1;
                    }
                }
                row[format!("lab {name}")] = json!({"pr":Pr::of(&s,&gt).json(),"seconds":secs,
                    "library_equals_lab": starts == s,
                    "library_only": starts.difference(&s).take(16).collect::<Vec<_>>(),
                    "lab_only": s.difference(&starts).take(16).collect::<Vec<_>>(),
                    "refused_true_false_by_reason":by_reason,
                    "lost_vs_frozen_true": frozen_starts.difference(&s).filter(|a|gt.contains_key(a)).count(),
                    "lost_vs_frozen_false": frozen_starts.difference(&s).filter(|a|!gt.contains_key(a)).count(),
                    "gained_vs_frozen": s.difference(&frozen_starts).count()});
                for t in std::env::var("FIN_TRACE")
                    .unwrap_or_default()
                    .split(',')
                    .filter(|s| !s.is_empty())
                {
                    let t = u32::from_str_radix(t.trim_start_matches("0x"), 16)?;
                    let covering: Vec<String> = r
                        .fin_runs
                        .iter()
                        .flat_map(|(&o, runs)| {
                            runs.iter()
                                .filter(move |run| run.0 <= t && t < run.1 && o != t)
                                .map(move |run| {
                                    format!(
                                        "{o:#x}:{:#x}-{:#x} tail={} weak={} {}",
                                        run.0, run.1, run.2, run.3, run.4
                                    )
                                })
                        })
                        .collect();
                    eprintln!(
                        "TRACE {name} {t:#x} accepted={:?} refused={:?} walked={} proposals={:x?} covering={covering:?} funclet_owner={:x?}",
                        r.accepted.get(&t),
                        r.refused.get(&t),
                        r.fin_runs.contains_key(&t),
                        r.fin_proposals.get(&t),
                        r.fin_funclets.get(&t)
                    );
                }
                if std::env::var("FIN_ATTRIBUTE").is_ok() {
                    attribute(&mut out, &label, &image, &map, &gt, &r)?;
                }
            }
            writeln!(out, "{row}")?;
            eprintln!("{row}");
        }
        Ok(())
    }

    /// One row per DirectCall-only library start that is no PDB function.
    fn attribute(
        out: &mut std::fs::File,
        label: &str,
        image: &PeImage,
        map: &FunctionMap,
        gt: &BTreeMap<u32, Option<u32>>,
        r: &x86_recall_fin::ResultSet,
    ) -> anyhow::Result<()> {
        let gt_starts: Vec<u32> = gt.keys().copied().collect();
        let mut starts: BTreeSet<u32> = map.functions().iter().map(|f| f.start).collect();
        let lab_starts = std::env::var("FIN_LAB_STARTS").is_ok();
        if lab_starts {
            starts = r
                .accepted
                .keys()
                .copied()
                .chain(
                    map.x86_discovery_trace()
                        .map(|t| t.seeds.keys().copied().collect::<Vec<_>>())
                        .unwrap_or_default(),
                )
                .collect();
        }
        let lab_rows: Vec<(u32, Vec<Evidence>, String)> = r
            .accepted
            .iter()
            .map(|(&at, s)| {
                let p = r.first_proposers.get(&at);
                (
                    at,
                    p.map(|p| vec![Evidence::DirectCall { site: p.1 }])
                        .unwrap_or_default(),
                    format!("{s:?}"),
                )
            })
            .collect();
        let lib_rows: Vec<(u32, Vec<Evidence>, String)> = map
            .functions()
            .iter()
            .filter(|f| {
                f.evidence
                    .iter()
                    .all(|e| matches!(e, Evidence::DirectCall { .. }))
            })
            .map(|f| (f.start, f.evidence.clone(), String::new()))
            .collect();
        for (t, evidence, sources) in if lab_starts { lab_rows } else { lib_rows } {
            if gt.contains_key(&t) {
                continue;
            }
            let f = (evidence, sources);
            let i = gt_starts.partition_point(|&s| s <= t);
            let container = i.checked_sub(1).map(|i| gt_starts[i]);
            let next = gt_starts.get(i).copied();
            let c_end = container.and_then(|c| gt[&c]);
            let inside = container.is_some() && c_end.is_none_or(|e| t < e);
            let sites: Vec<u32> =
                f.0.iter()
                    .filter_map(|e| match e {
                        Evidence::DirectCall { site } => Some(*site),
                        _ => None,
                    })
                    .collect();
            let lo = container.unwrap_or(0);
            let hi = next.unwrap_or(u32::MAX);
            let callers_in_container = sites.iter().all(|&s| lo <= s && s < hi);
            // Owner walks covering the target in the laboratory.
            let covering: Vec<Value> = r
                .fin_runs
                .iter()
                .flat_map(|(&owner, runs)| {
                    runs.iter()
                        .filter(move |run| run.0 <= t && t < run.1 && owner != t)
                        .map(move |run| json!([owner, run.2, run.3, run.4]))
                })
                .collect();
            let _c_runs: Vec<Value> = container
                .and_then(|c| r.fin_runs.get(&c))
                .map(|runs| {
                    runs.iter()
                        .filter(|run| run.4 == "funclet")
                        .map(|run| json!([run.0, run.1]))
                        .collect()
                })
                .unwrap_or_default();
            let c_funclets: Vec<Value> = r
                .fin_funclets
                .iter()
                .filter(|(_, (owner, _))| Some(*owner) == container)
                .map(|(&at, &(_, kind))| json!([at, kind]))
                .collect();
            writeln!(
                out,
                "{}",
                json!({"image":label,"target":t,"sources":f.1,"sites":sites,"container":container,
                    "container_end":c_end,"inside":inside,"callers_in_container":callers_in_container,
                    "container_is_start":container.is_some_and(|c|starts.contains(&c)),
                    "container_walked":container.is_some_and(|c|r.fin_runs.contains_key(&c)),
                    "lab_accepts":r.accepted.contains_key(&t),
                    "lab_refused":r.refused.get(&t).map(|x|format!("{x:?}")),
                    "covering":covering,"container_funclets":c_funclets,
                    "proposals":r.fin_proposals.get(&t).map(|v| v.iter().map(|p| format!("{:x?}", p)).collect::<Vec<_>>()),
                    "target_text":text(image,t,6),
                    "container_text":container.map(|c|text(image,c,12)),
                    "names":NAMES.lock().unwrap().range(container.unwrap_or(0)..=t).map(|(a,n)|format!("{a:#x} {n:?}")).collect::<Vec<_>>()})
            )?;
        }
        Ok(())
    }
}

fn main() -> anyhow::Result<()> {
    #[cfg(all(feature = "pdb-symbols", feature = "serde"))]
    return eval::main();
    #[cfg(not(all(feature = "pdb-symbols", feature = "serde")))]
    anyhow::bail!("requires the pdb-symbols and serde features")
}
