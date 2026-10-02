//! The witness's `truth.json` (task DUMP-CORPUS): the schema, read and
//! checked. The witness writes it (`rdex/tests/heap_witness/heap_witness.c`,
//! `write_truth`) after it is released from its park; everything in it was
//! taken at the park point, except `heapwalk_after` and `threads_after`,
//! which were taken on release and say whether the park held.

use super::json::{self, Json};

pub(crate) const SCHEMA: &str = "rdex-dump-corpus-truth/1";
/// The largest truth file read.
pub(crate) const MAX_TRUTH_BYTES: u64 = 256 << 20;

/// HeapWalk's flags.
pub(crate) const PROCESS_HEAP_REGION: u64 = 0x1;
pub(crate) const PROCESS_HEAP_UNCOMMITTED_RANGE: u64 = 0x2;
pub(crate) const PROCESS_HEAP_ENTRY_BUSY: u64 = 0x4;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct WalkEntry {
    pub heap: u64,
    pub data: u64,
    pub size: u64,
    pub overhead: u64,
    pub flags: u64,
}

impl WalkEntry {
    /// A block: neither a region nor an uncommitted range.
    pub(crate) fn is_block(&self) -> bool {
        self.flags & (PROCESS_HEAP_REGION | PROCESS_HEAP_UNCOMMITTED_RANGE) == 0
    }

    pub(crate) fn is_busy(&self) -> bool {
        self.flags & PROCESS_HEAP_ENTRY_BUSY != 0
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Vfptr {
    pub offset: u64,
    pub value: u64,
    pub rva: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LiveObject {
    pub address: u64,
    pub class: String,
    pub storage: String,
    pub size: u64,
    pub vfptrs: Vec<Vfptr>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct FreedObject {
    pub address: u64,
    pub class: String,
    pub storage: String,
    pub size: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Global {
    pub name: String,
    pub address: u64,
    pub size: u64,
    pub class: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Decoy {
    pub address: u64,
    pub value: u64,
    pub class: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Vftable {
    pub class: String,
    pub offset: u64,
    pub value: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Module {
    pub path: String,
    pub base: u64,
    pub size: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Truth {
    pub arch: String,
    pub pointer_bytes: u64,
    pub pid: u64,
    pub image_base: u64,
    pub heaps: Vec<u64>,
    pub walk: Vec<WalkEntry>,
    pub walk_after: Vec<WalkEntry>,
    pub objects: Vec<LiveObject>,
    pub freed: Vec<FreedObject>,
    pub globals: Vec<Global>,
    pub decoys: Vec<Decoy>,
    /// Every class's vftables, the bases' too.
    pub vftables: Vec<Vftable>,
    /// Each class's destructor chain: the class, then every base whose
    /// destructor runs on the subobject at that vfptr offset, the root
    /// last; keyed by class and vfptr offset.
    pub chains: std::collections::BTreeMap<(String, u64), Vec<String>>,
    pub modules: Vec<Module>,
    pub threads: Vec<u64>,
    pub threads_after: Vec<u64>,
}

fn field<'a>(v: &'a Json, key: &str, what: &str) -> Result<&'a Json, String> {
    v.get(key).ok_or_else(|| format!("{what}: no `{key}`"))
}

fn hex(v: &Json, key: &str, what: &str) -> Result<u64, String> {
    field(v, key, what)?
        .as_u64()
        .ok_or_else(|| format!("{what}: `{key}` is not a number or a 0x string"))
}

fn text(v: &Json, key: &str, what: &str) -> Result<String, String> {
    field(v, key, what)?
        .as_str()
        .map(str::to_string)
        .ok_or_else(|| format!("{what}: `{key}` is not a string"))
}

fn array<'a>(v: &'a Json, key: &str) -> Result<&'a [Json], String> {
    field(v, key, "truth")?
        .as_array()
        .ok_or_else(|| format!("truth: `{key}` is not an array"))
}

fn walk(v: &Json, key: &str, columns: usize) -> Result<Vec<WalkEntry>, String> {
    array(v, key)?
        .iter()
        .enumerate()
        .map(|(i, row)| {
            let cells = row
                .as_array()
                .filter(|c| c.len() == columns)
                .ok_or_else(|| format!("truth: {key}[{i}] is not a row of {columns}"))?;
            let n = |j: usize| {
                cells[j]
                    .as_u64()
                    .ok_or_else(|| format!("truth: {key}[{i}][{j}] is not a number"))
            };
            Ok(WalkEntry {
                heap: n(0)?,
                data: n(1)?,
                size: n(2)?,
                overhead: n(3)?,
                flags: n(4)?,
            })
        })
        .collect()
}

pub(crate) fn read(text_in: &str) -> Result<Truth, String> {
    let v = json::parse(text_in)?;
    let schema = text(&v, "schema", "truth")?;
    if schema != SCHEMA {
        return Err(format!("truth: schema `{schema}`, expected `{SCHEMA}`"));
    }
    let arch = text(&v, "arch", "truth")?;
    let pointer_bytes = hex(&v, "pointer_bytes", "truth")?;
    match (arch.as_str(), pointer_bytes) {
        ("x64", 8) | ("x86", 4) => {}
        other => return Err(format!("truth: arch and pointer size disagree: {other:?}")),
    }
    let walk_rows = walk(&v, "heapwalk", 8)?;
    let done = hex(&v, "done", "truth")?;
    // `done` is written last and repeats the walk's length: a file cut
    // short, or a walk that lost rows, is refused rather than read.
    if done != walk_rows.len() as u64 {
        return Err(format!(
            "truth: `done` says {done} walk entries, the file has {}",
            walk_rows.len()
        ));
    }
    let objects = array(&v, "objects")?
        .iter()
        .map(|o| {
            let vfptrs = field(o, "vfptrs", "object")?
                .as_array()
                .ok_or("object: `vfptrs` is not an array")?
                .iter()
                .map(|f| {
                    Ok(Vfptr {
                        offset: hex(f, "offset", "vfptr")?,
                        value: hex(f, "value", "vfptr")?,
                        rva: hex(f, "rva", "vfptr")?,
                    })
                })
                .collect::<Result<Vec<_>, String>>()?;
            if vfptrs.is_empty() {
                return Err("object: no vfptr".to_string());
            }
            Ok(LiveObject {
                address: hex(o, "address", "object")?,
                class: text(o, "class", "object")?,
                storage: text(o, "storage", "object")?,
                size: hex(o, "size", "object")?,
                vfptrs,
            })
        })
        .collect::<Result<Vec<_>, String>>()?;
    let freed = array(&v, "freed")?
        .iter()
        .map(|o| {
            Ok(FreedObject {
                address: hex(o, "address", "freed")?,
                class: text(o, "class", "freed")?,
                storage: text(o, "storage", "freed")?,
                size: hex(o, "size", "freed")?,
            })
        })
        .collect::<Result<Vec<_>, String>>()?;
    let globals = array(&v, "globals")?
        .iter()
        .map(|g| {
            Ok(Global {
                name: text(g, "name", "global")?,
                address: hex(g, "address", "global")?,
                size: hex(g, "size", "global")?,
                class: match field(g, "class", "global")? {
                    Json::Null => None,
                    Json::Str(s) => Some(s.clone()),
                    _ => return Err("global: `class` is neither a string nor null".to_string()),
                },
            })
        })
        .collect::<Result<Vec<_>, String>>()?;
    let decoys = array(&v, "decoys")?
        .iter()
        .map(|d| {
            Ok(Decoy {
                address: hex(d, "address", "decoy")?,
                value: hex(d, "value", "decoy")?,
                class: text(d, "class", "decoy")?,
            })
        })
        .collect::<Result<Vec<_>, String>>()?;
    // Each vfptr's destructor chain, from its vftable record: the class
    // first, the root last. Optional: a truth written before the chains
    // were recorded has none.
    let mut chains = std::collections::BTreeMap::new();
    for t in array(&v, "vftables")? {
        let Some(chain) = t.get("chain") else {
            continue;
        };
        let names = chain
            .as_array()
            .ok_or("vftable: `chain` is not an array")?
            .iter()
            .map(|n| {
                n.as_str()
                    .map(str::to_string)
                    .ok_or("vftable: a non-string class in `chain`")
            })
            .collect::<Result<Vec<_>, _>>()?;
        chains.insert(
            (text(t, "class", "vftable")?, hex(t, "offset", "vftable")?),
            names,
        );
    }
    let vftables = array(&v, "vftables")?
        .iter()
        .map(|t| {
            Ok(Vftable {
                class: text(t, "class", "vftable")?,
                offset: hex(t, "offset", "vftable")?,
                value: hex(t, "value", "vftable")?,
            })
        })
        .collect::<Result<Vec<_>, String>>()?;
    let modules = array(&v, "modules")?
        .iter()
        .map(|m| {
            Ok(Module {
                path: text(m, "path", "module")?,
                base: hex(m, "base", "module")?,
                size: hex(m, "size", "module")?,
            })
        })
        .collect::<Result<Vec<_>, String>>()?;
    let ids = |key: &str| -> Result<Vec<u64>, String> {
        array(&v, key)?
            .iter()
            .map(|t| {
                t.as_u64()
                    .ok_or_else(|| format!("truth: `{key}` holds a non-number"))
            })
            .collect()
    };
    let heaps = ids("heaps")?;
    if heaps.is_empty() {
        return Err("truth: no heaps".to_string());
    }
    if modules.is_empty() {
        return Err("truth: no modules".to_string());
    }
    Ok(Truth {
        arch,
        pointer_bytes,
        pid: hex(&v, "pid", "truth")?,
        image_base: hex(&v, "image_base", "truth")?,
        heaps,
        walk: walk_rows,
        walk_after: walk(&v, "heapwalk_after", 5)?,
        objects,
        freed,
        globals,
        decoys,
        vftables,
        chains,
        modules,
        threads: ids("threads")?,
        threads_after: ids("threads_after")?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An excerpt of a real x64 witness's truth.json (2026-10-02), cut down
    /// to a few rows of each array by hand; `done` matches the rows kept.
    pub(crate) const EXCERPT: &str = include_str!("fixtures/truth_excerpt.json");

    #[test]
    fn the_truth_schema_reads_the_witness_excerpt() {
        let t = read(EXCERPT).expect("the excerpt is a valid truth file");
        assert_eq!(t.arch, "x64");
        assert!(!t.walk.is_empty() && !t.walk_after.is_empty());
        assert!(
            t.objects.iter().any(|o| o.vfptrs.len() > 1),
            "a multiple-inheritance object"
        );
        assert!(t.objects.iter().any(|o| o.storage == "stack"));
        assert!(t.objects.iter().any(|o| o.storage == "global"));
        assert!(!t.freed.is_empty() && !t.decoys.is_empty() && !t.globals.is_empty());
        assert!(t.globals.iter().any(|g| g.class.is_none()));
        assert!(!t.threads.is_empty());
    }

    #[test]
    fn a_truth_cut_short_or_of_another_schema_is_refused() {
        let wrong_done = EXCERPT.replace("\"done\":", "\"done\":1000000+");
        assert!(read(&wrong_done).is_err());
        let fewer = EXCERPT.replacen("\"done\":", "\"done\":9", 1);
        assert!(
            read(&fewer).unwrap_err().contains("done"),
            "a `done` that disagrees"
        );
        let schema = EXCERPT.replace(SCHEMA, "rdex-dump-corpus-truth/0");
        assert!(read(&schema).unwrap_err().contains("schema"));
        let arch = EXCERPT.replace("\"pointer_bytes\":8", "\"pointer_bytes\":4");
        assert!(read(&arch).unwrap_err().contains("disagree"));
        let cut = &EXCERPT[..EXCERPT.len() / 2];
        assert!(read(cut).is_err());
    }
}
