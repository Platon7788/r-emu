//! Exact-RVA PDB diagnostics for measured starts. Never changes the finder or GT.
//! Missing/mismatched PDBs are unavailable evidence, not zero symbol hits.
#[cfg(feature = "pdb-symbols")]
mod diagnostic {
    use anyhow::{Context, Result, ensure};
    use pdb::FallibleIterator;
    use rdex::{
        pe_debug::{DebugPayload, read_pe_debug_directory},
        pe_image::PeImage,
    };
    use serde_json::{Value, json};
    use std::{
        collections::{BTreeMap, BTreeSet},
        io::{BufRead, Write},
        path::{Path, PathBuf},
    };

    #[derive(Default)]
    struct Symbols {
        public: BTreeMap<u32, BTreeSet<String>>,
        procedures: BTreeMap<u32, BTreeSet<(String, String)>>,
    }
    type TruthRanges = (BTreeSet<u32>, Vec<(u32, u32)>);

    fn read_symbols(path: &Path, expected: &rdex::pe_debug::PdbInfo) -> Result<Symbols> {
        let mut pdb = pdb::PDB::open(std::fs::File::open(path)?)?;
        let identity = pdb.pdb_information()?;
        ensure!(
            identity.guid.to_bytes_le() == expected.guid && identity.age == expected.age,
            "PDB GUID/age mismatch"
        );
        let address_map = pdb.address_map()?;
        let mut out = Symbols::default();
        let global = pdb.global_symbols()?;
        let mut symbols = global.iter();
        while let Some(symbol) = symbols.next()? {
            if let Ok(pdb::SymbolData::Public(p)) = symbol.parse()
                && let Some(at) = p.offset.to_rva(&address_map)
            {
                out.public
                    .entry(at.0)
                    .or_default()
                    .insert(p.name.to_string().into_owned());
            }
        }
        let dbi = pdb.debug_information()?;
        let mut modules = dbi.modules()?;
        while let Some(module) = modules.next()? {
            let name = format!("{} | {}", module.module_name(), module.object_file_name());
            if let Some(info) = pdb.module_info(&module)? {
                let mut symbols = info.symbols()?;
                while let Some(symbol) = symbols.next()? {
                    if let Ok(pdb::SymbolData::Procedure(p)) = symbol.parse()
                        && let Some(at) = p.offset.to_rva(&address_map)
                    {
                        out.procedures
                            .entry(at.0)
                            .or_default()
                            .insert((name.clone(), p.name.to_string().into_owned()));
                    }
                }
            }
        }
        Ok(out)
    }

    fn truth(path: &Path, image: &PeImage, count: usize) -> Result<TruthRanges> {
        let mut pairs = Vec::new();
        for line in std::fs::read_to_string(path)?
            .lines()
            .filter(|s| !s.trim().is_empty())
        {
            let words: Vec<_> = line.split_whitespace().collect();
            ensure!(words.len() == 2, "GT row");
            pairs.push((
                u64::from_str_radix(words[0].trim_start_matches("0x"), 16)?,
                u64::from_str_radix(words[1].trim_start_matches("0x"), 16)?,
            ));
        }
        let lowest = pairs.iter().map(|v| v.0).min().context("empty GT")?;
        let mut bases = vec![image.base(), lowest & !0xffff];
        bases.dedup();
        for base in bases {
            let starts: BTreeSet<_> = pairs
                .iter()
                .filter_map(|&(lo, _)| u32::try_from(lo.checked_sub(base)?).ok())
                .collect();
            if starts.len() != count
                || 100 * starts.iter().filter(|&&at| image.is_code_rva(at)).count() < 99 * count
            {
                continue;
            }
            let mut ranges: Vec<_> = pairs
                .iter()
                .filter_map(|&(lo, hi)| {
                    let lo = u32::try_from(lo.checked_sub(base)?).ok()?;
                    let hi = u32::try_from(hi.checked_sub(base)?).ok()?;
                    (lo < hi && u64::from(hi) <= image.size_of_image()).then_some((lo, hi))
                })
                .collect();
            ranges.sort_unstable();
            let mut merged: Vec<(u32, u32)> = Vec::new();
            for (lo, hi) in ranges {
                if let Some(last) = merged.last_mut()
                    && lo <= last.1
                {
                    last.1 = last.1.max(hi);
                } else {
                    merged.push((lo, hi));
                }
            }
            return Ok((starts, merged));
        }
        anyhow::bail!("GT base/count mismatch")
    }

    fn inside(ranges: &[(u32, u32)], at: u32) -> bool {
        let n = ranges.partition_point(|&(lo, _)| lo <= at);
        n != 0 && at < ranges[n - 1].1
    }

    pub fn run() -> Result<()> {
        let args: Vec<_> = std::env::args_os().skip(1).collect();
        ensure!(
            args.len() >= 4,
            "usage: x86_recall_symbols <measurement.jsonl> <new.jsonl> <pdb-map.json> <dataset>..."
        );
        // Explicit per-sample mappings, never a recursive symbol search or
        // opening the build-machine path embedded in the CodeView record.
        let mapping: BTreeMap<String, PathBuf> =
            serde_json::from_reader(std::fs::File::open(&args[2])?)?;
        let roots: BTreeMap<_, _> = args[3..]
            .iter()
            .map(|p| {
                let path = PathBuf::from(p);
                Ok((
                    path.file_name()
                        .context("dataset name")?
                        .to_string_lossy()
                        .into_owned(),
                    path,
                ))
            })
            .collect::<Result<_>>()?;
        let input = std::io::BufReader::new(std::fs::File::open(&args[0])?);
        let mut output = std::io::BufWriter::new(
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&args[1])?,
        );
        for line in input.lines() {
            let row: Value = serde_json::from_str(&line?)?;
            let sample = row["sample"].as_str().context("sample")?;
            let parts: Vec<_> = sample.split('/').collect();
            ensure!(parts.len() == 4, "sample shape");
            let root = roots.get(parts[0]).context("dataset not authorised")?;
            let binary = root
                .join("binaries")
                .join(parts[1])
                .join(parts[2])
                .join(parts[3]);
            let image = PeImage::load(&std::fs::read(&binary)?)?;
            let (gt, ranges) = truth(
                &root.join("ground-truth").join(parts[2]).join(parts[3]),
                &image,
                row["gt"].as_u64().context("GT count")? as usize,
            )?;
            let expected =
                read_pe_debug_directory(&image)?
                    .into_iter()
                    .find_map(|e| match e.payload {
                        DebugPayload::CodeView(p) => Some(p),
                        _ => None,
                    });
            let key = format!("{}/{}/{}", parts[0], parts[2], parts[3]);
            let pdb_path = mapping.get(&key);
            let symbols = match (pdb_path, &expected) {
                (Some(path), Some(expected)) => Some(
                    read_symbols(path, expected)
                        .with_context(|| format!("{key}: {}", path.display()))?,
                ),
                _ => None,
            };
            let mut cases = Vec::new();
            for start in row["starts"].as_array().context("starts")? {
                let at = u32::try_from(start.as_u64().context("RVA")?)?;
                if gt.contains(&at) || inside(&ranges, at) {
                    continue;
                }
                let public = symbols
                    .as_ref()
                    .map(|s| s.public.get(&at).cloned().unwrap_or_default());
                let procedures = symbols
                    .as_ref()
                    .map(|s| s.procedures.get(&at).cloned().unwrap_or_default());
                let mut case = json!({"rva":at,"rva_hex":format!("0x{at:x}"),"public_symbols":public,"compiland_procedures_outside_GT":procedures,
                    "sources":row["discovery_sources"][at.to_string()],"first_proposer":row["first_proposers"][at.to_string()]});
                case["public_at_exact_rva"] = public.as_ref().map(|v| !v.is_empty()).into();
                case["procedure_at_exact_rva_outside_GT"] =
                    procedures.as_ref().map(|v| !v.is_empty()).into();
                cases.push(case);
            }
            let public_count = symbols.as_ref().map(|_| {
                cases
                    .iter()
                    .filter(|c| c["public_at_exact_rva"] == true)
                    .count()
            });
            let procedure_count = symbols.as_ref().map(|_| {
                cases
                    .iter()
                    .filter(|c| c["procedure_at_exact_rva_outside_GT"] == true)
                    .count()
            });
            let cv =
                expected.map(|p| json!({"filename":p.filename,"guid_bytes":p.guid,"age":p.age}));
            writeln!(
                output,
                "{}",
                json!({"sample":sample,"variant":row["variant"],"outside_count":cases.len(),"pdb_available":symbols.is_some(),
                "pdb_status":if symbols.is_some() {"GUID/age matched"} else {"unavailable: no explicit matching FuncPEval PDB"},"codeview":cv,"pdb_path":pdb_path,
                "public_count":public_count,"procedure_count":procedure_count,"cases":cases,"GT_unchanged":true,
                "method":"exact mapped RVA, S_PUB32 globals and procedure records in every DBI compiland; procedure hits are outside the supplied module_function GT, never added to GT; unavailable is null, never false"})
            )?;
            output.flush()?;
        }
        Ok(())
    }

    #[cfg(all(test, target_env = "msvc"))]
    mod tests {
        use super::*;
        #[test]
        fn built_pdb_has_symbols_and_wrong_identity_is_rejected() {
            let exe = std::env::current_exe().unwrap();
            let image = PeImage::load(&std::fs::read(&exe).unwrap()).unwrap();
            let mut expected = read_pe_debug_directory(&image)
                .unwrap()
                .into_iter()
                .find_map(|e| match e.payload {
                    DebugPayload::CodeView(p) => Some(p),
                    _ => None,
                })
                .expect("MSVC example test must have a CodeView record");
            let path = exe.with_extension("pdb");
            let symbols = read_symbols(&path, &expected).unwrap();
            assert!(!symbols.public.is_empty());
            assert!(!symbols.procedures.is_empty());
            expected.age += 1;
            assert!(read_symbols(&path, &expected).is_err());
        }
    }
}

fn main() -> anyhow::Result<()> {
    #[cfg(feature = "pdb-symbols")]
    return diagnostic::run();
    #[cfg(not(feature = "pdb-symbols"))]
    anyhow::bail!("x86_recall_symbols requires pdb-symbols")
}
