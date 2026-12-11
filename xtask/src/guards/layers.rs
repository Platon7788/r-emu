//! rdex's modules sit in declared layers, and no module reaches up.

#![cfg(test)]

use crate::test_support::{masked, production_files_under, production_part};
use crate::util::workspace_root;
use std::collections::{BTreeMap, BTreeSet};

// --- The layers of rdex (task ARCH-AUDIT-1) -------------------------------

/// The layers, lowest first. A module may reference its own layer and
/// those below it, never one above.
const LAYER_NAMES: [&str; 5] = ["foundation", "readers", "facts", "execution", "facade"];

/// Every top-level module of `rdex/src` (a `.rs` file, a directory, or
/// both) and its layer, an index into [`LAYER_NAMES`]. `lib.rs` is the
/// crate root and is not a module here; a name it re-exports is placed
/// in the module it comes from.
pub(super) const RDEX_LAYERS: &[(&str, usize)] = &[
    // 0 foundation: vocabulary and plumbing that know no file format.
    ("limits", 0),
    ("diagnostics", 0),
    ("pe_load_note", 0),
    ("cancel", 0),
    ("read_in_pieces", 0),
    ("zero_fill", 0),
    ("demangle", 0),
    ("pe_provenance", 0),
    ("minidump_memory", 0),
    // Captured memory as pieces of files, mapped (task ARCH-AUDIT-2a1, R37.1).
    ("piece_memory", 0),
    ("byte_source", 0),
    // The x86 frame-data postfix evaluator: text in, values out, memory
    // only through the caller's closure (task x86-call-stack, tier 1).
    ("frame_program", 0),
    // Stack height from 32-bit code, decoded not run: memory in, heights out
    // (task x86-call-stack, tier 2).
    ("stack_height", 0),
    // The digest of the code that produced this rdex (task R39).
    ("producer", 0),
    // 1 readers: one format each, from bytes or from memory.
    ("pe_file", 1),
    ("pe_image", 1),
    ("sparse_image", 1),
    ("pe_relocations", 1),
    ("pe_exports", 1),
    ("pe_imports", 1),
    ("pe_exception", 1),
    ("pe_cxx_eh", 1),
    ("pe_seh_x86", 1),
    ("pe_debug", 1),
    ("pe_load_config", 1),
    ("pe_rich", 1),
    ("pe_security", 1),
    ("pe_dvrt", 1),
    ("pe_clr", 1),
    ("clr_metadata", 1),
    ("pe_anomalies", 1),
    ("pe_identity", 1),
    ("pe_ordinals", 0),
    ("pe_inspect", 1),
    ("pe_certificates", 1),
    ("pe_resources", 1),
    ("apiset", 1),
    ("minidump_streams", 1),
    ("minidump_loader", 1),
    ("thread_context", 1),
    ("wow64_context", 1),
    ("work_meter", 1),
    ("parsed_image", 1),
    // A reader's bytes and header facts, a file image or a module in memory,
    // and the one read rule for holes (task ARCH-AUDIT-3a). Implements its
    // trait for `PeImage` here, so `pe_image` does not reference it.
    ("module_source", 1),
    // The ranges of a mapped module the loader writes after mapping it,
    // from the image's own tables (task ARCH-AUDIT-2a0).
    ("loader_written", 1),
    // The disk-image search and its vocabulary (task ARCH-AUDIT-2a1 moved it
    // down from `minidump_modules`, which re-exports every item at its old
    // path), so the process snapshot can name what a module's search found.
    ("disk_image", 1),
    ("pdb_store", 1),
    // Where a byte of a process snapshot comes from, and the per-module origin
    // table built from a file and loader_written's ranges (task ARCH-AUDIT-2a1).
    ("origin", 1),
    // One process, as captured, by any producer; memory asked by origin (task
    // ARCH-AUDIT-2a1).
    ("process_snapshot", 1),
    // A dumper's folder opened as the parts of one process snapshot, the
    // snapshot's third producer (task ARCH-AUDIT-2a2). It fills the
    // snapshot's passport and key inputs, which `process_snapshot` defines,
    // so `process_snapshot` does not reference it.
    ("dump_folder", 1),
    // Rebuilds an import directory from memory; reads, does not execute.
    ("pe_imports_rebuild", 1),
    // The process a reader answers for: a minidump (`minidump_loader`) implements
    // it, and the facts read through it. Its vocabulary, `ProcessArchitecture`,
    // is in `thread_context`.
    ("process_trait", 1),
    // Read TEBs and PEBs out of captured memory, and build the synthetic ones;
    // `TebLayout` and `NUMBER_OF_PROCESSORS` live here, below `winapi`.
    ("teb_worlds", 1),
    ("peb", 1),
    // 2 facts: what the readers' output means about a process.
    ("function_map", 2),
    ("pe_seeds", 2),
    ("pe_seh", 2),
    ("rtti", 2),
    ("pointer_tables", 2),
    ("virtual_calls", 2),
    ("evidence", 2),
    ("symbolizer", 2),
    ("pe_symbolizer", 2),
    ("objects", 2),
    ("dump_heap", 2),
    ("data_map", 2),
    ("call_stack", 2),
    ("minidump_modules", 2),
    ("unwind", 2),
    // What a function's `UNWIND_INFO` proves about its frame, its chain
    // folded (task FACADE4): reads through `pe_exception`, walks the
    // version-2 epilogues with `unwind`'s own rule.
    ("frame_facts", 2),
    // The certificate sandbox: one function of an image run in remu64 on
    // laid-out inputs (task K3d), moved down from `data_map` by task R22 S1
    // so `data_map` and the CRT helper certificates share it.
    ("sandbox", 2),
    // CRT helpers by role and behaviour (task R22): reads the function map
    // and the image's tables; its certificate will run the sandbox.
    ("crt_helpers", 2),
    // 3 execution: a process the engine runs, and the calls into it.
    ("address_space", 3),
    ("winapi", 3),
    ("executor", 3),
    ("execution_controller", 3),
    ("fastcall", 3),
    ("syscall", 3),
    ("vm_context", 3),
    ("win32_call", 3),
    ("tracer", 3),
    ("pe_process", 3),
    ("api_census", 3),
    // One function run on synthetic inputs (task R21, behind `oracle`): the
    // execution environment, R22's CRT helpers and the evidence tiers.
    ("function_probe", 3),
    // The product door over the probe's run (VectRE's R34, behind `emulate`).
    ("emulate", 3),
    // 4 facade: the published facts of a module, and the binary, which
    // reaches the library through `rdex::` and is not read here.
    ("facts", 4),
    ("main", 4),
];

/// The cycles between top-level modules that stay, each argued: the modules
/// of one strongly connected component, all in one layer, and why moving an
/// item cannot break it. The guard refuses any other cycle, and an entry
/// that no longer names exactly one.
const RDEX_CYCLES_ARGUED: &[(&[&str], &str)] = &[(
    &["pe_image", "pe_relocations"],
    "pe_image applies base relocations through pe_relocations' walk at load, and pe_relocations' public doors relocation_blocks and relocation_blocks_typed take a &PeImage. Breaking the cycle moves those two functions out of rdex::pe_relocations or changes their signature, which is a public API break (task ARCH-AUDIT-1 moved RelocationKind down and the DirectoryBytes impl up, so the two doors are all that is left)",
)];

/// One reference from code to a name at the crate root: the line, and
/// the first path segment after `crate::` (or after the `super::` chain
/// that reaches the root). `*` is a glob.
#[derive(Debug, PartialEq, Eq)]
struct RootReference {
    line: usize,
    name: String,
}

fn is_ident(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

/// The names a path segment at `at` in `code` brings in from the crate
/// root: one identifier, `*`, or the first identifier of each item of a
/// `{ .. }` group (`self` left out).
fn names_at(code: &[char], at: usize) -> Vec<String> {
    let mut j = at;
    while j < code.len() && code[j].is_whitespace() {
        j += 1;
    }
    match code.get(j) {
        Some('*') => vec!["*".to_string()],
        Some('{') => {
            let mut names = Vec::new();
            let mut depth = 0i32;
            let mut item_start = true;
            for &c in &code[j..] {
                match c {
                    '{' => {
                        depth += 1;
                        if depth == 1 {
                            item_start = true;
                            names.push(String::new());
                        }
                        continue;
                    }
                    '}' => {
                        depth -= 1;
                        if depth == 0 {
                            break;
                        }
                    }
                    ',' if depth == 1 => {
                        item_start = true;
                        names.push(String::new());
                        continue;
                    }
                    _ => {}
                }
                if depth == 1 && item_start {
                    let last = names.last_mut().expect("pushed at the group's start");
                    if is_ident(c) {
                        last.push(c);
                    } else if c == '*' && last.is_empty() {
                        last.push('*');
                        item_start = false;
                    } else if !c.is_whitespace() || !last.is_empty() {
                        item_start = false;
                    }
                }
            }
            names.retain(|n| !n.is_empty() && n != "self");
            names
        }
        _ => {
            let name: String = code[j..].iter().take_while(|&&c| is_ident(c)).collect();
            if name.is_empty() {
                Vec::new()
            } else {
                vec![name]
            }
        }
    }
}

/// The span of every inline `mod name { .. }` in `code`, as char
/// offsets, so a `super::` inside one is counted from its own depth.
fn inline_module_spans(code: &[char]) -> Vec<(usize, usize)> {
    let mut spans = Vec::new();
    let mut i = 0;
    while i + 4 < code.len() {
        let word = code[i..i + 4].iter().collect::<String>() == "mod "
            && (i == 0 || !is_ident(code[i - 1]));
        if !word {
            i += 1;
            continue;
        }
        let mut j = i + 4;
        while j < code.len() && code[j].is_whitespace() {
            j += 1;
        }
        while j < code.len() && is_ident(code[j]) {
            j += 1;
        }
        while j < code.len() && code[j].is_whitespace() {
            j += 1;
        }
        if code.get(j) == Some(&'{') {
            let mut depth = 0i32;
            for (k, &c) in code.iter().enumerate().skip(j) {
                if c == '{' {
                    depth += 1;
                } else if c == '}' {
                    depth -= 1;
                    if depth == 0 {
                        spans.push((j, k));
                        break;
                    }
                }
            }
        }
        i = j.max(i + 1);
    }
    spans
}

/// Every reference to the crate root in `code`, which is production
/// text with comments and literals already masked, of a file whose
/// module sits `depth` levels below the root (`a.rs` and `a/mod.rs` are
/// 1, `a/b.rs` is 2): `crate::m`, `crate::{m, n::x}`, `$crate::m`, and a
/// `super::` chain long enough to leave the top-level module.
fn root_references(code: &str, depth: usize) -> Vec<RootReference> {
    let chars: Vec<char> = code.chars().collect();
    let inline = inline_module_spans(&chars);
    let line_of = |at: usize| chars[..at].iter().filter(|&&c| c == '\n').count() + 1;
    let starts = |at: usize, word: &str| {
        word.chars()
            .enumerate()
            .all(|(k, w)| chars.get(at + k) == Some(&w))
    };
    // The offset just past `::` (spaces allowed around it) at `at`.
    let past_colons = |mut at: usize| {
        while at < chars.len() && chars[at].is_whitespace() {
            at += 1;
        }
        starts(at, "::").then_some(at + 2)
    };
    let mut found = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        let boundary = i == 0 || !is_ident(chars[i - 1]);
        if boundary && starts(i, "crate") && !chars.get(i + 5).is_some_and(|&c| is_ident(c)) {
            if let Some(after) = past_colons(i + 5) {
                for name in names_at(&chars, after) {
                    found.push(RootReference {
                        line: line_of(i),
                        name,
                    });
                }
            }
            i += 5;
            continue;
        }
        if boundary && starts(i, "super") && !chars.get(i + 5).is_some_and(|&c| is_ident(c)) {
            let mut hops = 0usize;
            let mut at = i;
            while starts(at, "super") && !chars.get(at + 5).is_some_and(|&c| is_ident(c)) {
                let Some(after) = past_colons(at + 5) else {
                    break;
                };
                hops += 1;
                at = after;
                while at < chars.len() && chars[at].is_whitespace() {
                    at += 1;
                }
            }
            let here = depth
                + inline
                    .iter()
                    .filter(|&&(from, to)| from < i && i < to)
                    .count();
            if hops > 0 && hops >= here {
                for name in names_at(&chars, at) {
                    found.push(RootReference {
                        line: line_of(i),
                        name,
                    });
                }
            }
            i = at.max(i + 5);
            continue;
        }
        i += 1;
    }
    found
}

/// The names `lib.rs` re-exports at the crate root, each with the
/// top-level module it comes from: `pub use m::X;`, `pub use m::{X, y::Z,
/// W as V};`.
fn crate_root_reexports(lib: &str) -> BTreeMap<String, String> {
    let code = masked(lib);
    let mut map = BTreeMap::new();
    for (at, _) in code.match_indices("pub use ") {
        let rest = &code[at + "pub use ".len()..];
        let Some(end) = rest.find(';') else {
            continue;
        };
        let path: String = rest[..end].split_whitespace().collect::<Vec<_>>().join(" ");
        let path = path
            .strip_prefix("crate::")
            .or_else(|| path.strip_prefix("self::"))
            .unwrap_or(&path);
        let Some((module, tail)) = path.split_once("::") else {
            continue;
        };
        for name in leaf_names(tail) {
            map.insert(name, module.to_string());
        }
    }
    map
}

/// The names a use tree binds: the last segment of each path, or its
/// `as` alias, through nested groups.
fn leaf_names(tree: &str) -> Vec<String> {
    let tree = tree.trim();
    if let Some(open) = tree.find('{') {
        let inner = &tree[open + 1..tree.rfind('}').unwrap_or(tree.len())];
        let mut items = Vec::new();
        let (mut depth, mut from) = (0i32, 0usize);
        for (k, c) in inner.char_indices() {
            match c {
                '{' => depth += 1,
                '}' => depth -= 1,
                ',' if depth == 0 => {
                    items.push(&inner[from..k]);
                    from = k + 1;
                }
                _ => {}
            }
        }
        items.push(&inner[from..]);
        return items.into_iter().flat_map(leaf_names).collect();
    }
    let name = match tree.split_once(" as ") {
        Some((_, alias)) => alias.trim(),
        None => tree.rsplit("::").next().unwrap_or(tree).trim(),
    };
    if name.is_empty() || name == "self" || name == "*" {
        Vec::new()
    } else {
        vec![name.to_string()]
    }
}

/// The code of a production source as the layer rule reads it: [`masked`],
/// and every other item or statement under `#[cfg(test)]` blanked too (a
/// test-only `use`, function, or the counter call a reader makes in test
/// builds only), from the attribute to the item's `;` or closing brace.
/// Test modules are already blank ([`production_part`]).
fn code_of(text: &str) -> String {
    let mut code: Vec<char> = masked(text).chars().collect();
    let marker: Vec<char> = "#[cfg(test)]".chars().collect();
    let mut i = 0;
    while i + marker.len() <= code.len() {
        if code[i..i + marker.len()] != marker[..] {
            i += 1;
            continue;
        }
        let mut j = i + marker.len();
        let (mut depth, mut end) = (0i32, code.len());
        while j < code.len() {
            match code[j] {
                '(' | '[' => depth += 1,
                ')' | ']' => depth -= 1,
                ';' if depth == 0 => {
                    end = j + 1;
                    break;
                }
                '{' if depth == 0 => {
                    let mut braces = 0i32;
                    for (k, &c) in code.iter().enumerate().skip(j) {
                        if c == '{' {
                            braces += 1;
                        } else if c == '}' {
                            braces -= 1;
                            if braces == 0 {
                                end = k + 1;
                                break;
                            }
                        }
                    }
                    break;
                }
                _ => {}
            }
            j += 1;
        }
        for c in &mut code[i..end] {
            if *c != '\n' {
                *c = ' ';
            }
        }
        i = end;
    }
    code.into_iter().collect()
}

/// One production source of rdex: its path under `rdex/src`, and its
/// text with test modules blanked ([`production_part`]).
struct Source {
    path: String,
    text: String,
}

/// The top-level module a path under `rdex/src` belongs to, and its
/// depth below the crate root; `None` for `lib.rs`.
fn module_of(path: &str) -> Option<(String, usize)> {
    let parts: Vec<&str> = path.split('/').collect();
    let top = parts[0].strip_suffix(".rs").unwrap_or(parts[0]);
    if parts.len() == 1 && top == "lib" {
        return None;
    }
    let depth = parts.len() - usize::from(parts.last() == Some(&"mod.rs"));
    Some((top.to_string(), depth))
}

/// Everything the layer rule refuses in `sources`, against `table`:
/// an upward reference (file, line, both modules and their layers), a
/// crate-root name the guard cannot place, a module on disk the table
/// does not name or a table entry with no module, a cycle between
/// top-level modules that `argued` does not name exactly (or that spans
/// layers), and an `argued` entry that is no longer a cycle.
fn layer_offences(
    table: &[(&str, usize)],
    argued: &[(&[&str], &str)],
    on_disk: &BTreeSet<String>,
    reexports: &BTreeMap<String, String>,
    sources: &[Source],
) -> Vec<String> {
    let mut offences = Vec::new();
    let layer: BTreeMap<&str, usize> = table.iter().copied().collect();
    for module in on_disk {
        if !layer.contains_key(module.as_str()) {
            offences.push(format!(
                "rdex/src/{module} is a top-level module that RDEX_LAYERS does not place: give it a layer"
            ));
        }
    }
    for (module, _) in table {
        if !on_disk.contains(*module) {
            offences.push(format!(
                "RDEX_LAYERS names {module}, which is not a top-level module of rdex/src: remove the line"
            ));
        }
    }
    let mut edges: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for source in sources {
        let Some((from, depth)) = module_of(&source.path) else {
            continue;
        };
        if from == "main" {
            continue;
        }
        for reference in root_references(&code_of(&source.text), depth) {
            let to = if on_disk.contains(&reference.name) {
                reference.name.clone()
            } else if let Some(module) = reexports.get(&reference.name) {
                module.clone()
            } else {
                offences.push(format!(
                    "rdex/src/{}:{}: {from} names crate::{}, which is neither a module nor a name lib.rs re-exports from one: name the module it lives in",
                    source.path, reference.line, reference.name
                ));
                continue;
            };
            if to == from {
                continue;
            }
            edges.entry(from.clone()).or_default().insert(to.clone());
            if let (Some(&low), Some(&high)) = (layer.get(from.as_str()), layer.get(to.as_str()))
                && high > low
            {
                offences.push(format!(
                    "rdex/src/{}:{}: {from} (layer {low} {}) references {to} (layer {high} {})",
                    source.path, reference.line, LAYER_NAMES[low], LAYER_NAMES[high]
                ));
            }
        }
    }
    let mut argued_found = vec![false; argued.len()];
    for (cycle, members) in cycles(&edges) {
        let entry = argued.iter().position(|(set, _)| {
            let mut set: Vec<&str> = set.to_vec();
            set.sort_unstable();
            set == members.iter().map(String::as_str).collect::<Vec<_>>()
        });
        let layers: BTreeSet<Option<&usize>> =
            members.iter().map(|m| layer.get(m.as_str())).collect();
        match entry {
            Some(i) if layers.len() == 1 => argued_found[i] = true,
            Some(i) => {
                argued_found[i] = true;
                offences.push(format!(
                    "RDEX_CYCLES_ARGUED allows the cycle {}, whose modules are not in one layer: a cycle across layers is an upward reference",
                    members.join(" ")
                ));
            }
            None => offences.push(format!(
                "a cycle between top-level modules: {} (one cycle of a strongly connected component of {} modules: {})",
                cycle.join(" -> "),
                members.len(),
                members.join(" ")
            )),
        }
    }
    for ((set, _), found) in argued.iter().zip(argued_found) {
        if !found {
            offences.push(format!(
                "RDEX_CYCLES_ARGUED lists {}, which is not a cycle of rdex's modules (or not exactly one): remove or correct the entry",
                set.join(" ")
            ));
        }
    }
    offences
}

/// One cycle through each strongly connected component of `edges` that
/// has more than one module, as a closed path of module names, with the
/// component's members.
fn cycles(edges: &BTreeMap<String, BTreeSet<String>>) -> Vec<(Vec<String>, Vec<String>)> {
    let reaches = |from: &str, to: &str| {
        let mut seen = BTreeSet::new();
        let mut pending = vec![from.to_string()];
        while let Some(at) = pending.pop() {
            for next in edges.get(&at).into_iter().flatten() {
                if next == to {
                    return true;
                }
                if seen.insert(next.clone()) {
                    pending.push(next.clone());
                }
            }
        }
        false
    };
    let mut done: BTreeSet<String> = BTreeSet::new();
    let mut found = Vec::new();
    for start in edges.keys() {
        if done.contains(start) || !reaches(start, start) {
            continue;
        }
        // A shortest path back to `start`, breadth first.
        let mut back: BTreeMap<String, String> = BTreeMap::new();
        let mut queue = std::collections::VecDeque::from([start.clone()]);
        let mut last = None;
        'search: while let Some(at) = queue.pop_front() {
            for next in edges.get(&at).into_iter().flatten() {
                if next == start {
                    last = Some(at.clone());
                    break 'search;
                }
                if !back.contains_key(next) {
                    back.insert(next.clone(), at.clone());
                    queue.push_back(next.clone());
                }
            }
        }
        let mut chain = Vec::new();
        let mut at = last.expect("start reaches itself");
        while &at != start {
            chain.push(at.clone());
            at = back[&at].clone();
        }
        chain.reverse();
        let mut path = vec![start.clone()];
        path.extend(chain);
        path.push(start.clone());
        let members: Vec<String> = edges
            .keys()
            .filter(|module| reaches(start, module) && reaches(module, start))
            .cloned()
            .collect();
        done.extend(members.iter().cloned());
        found.push((path, members));
    }
    found
}

/// **No module of rdex references a module of a higher layer, and the
/// top-level modules form no cycle** (task ARCH-AUDIT-1). Until this
/// task 44 of rdex's modules were one strongly connected component, so
/// no module could be read, tested or moved to another crate without
/// the rest; [`RDEX_LAYERS`] is the order that replaced it.
///
/// A reference is `crate::m` (with `$crate`), each item of
/// `crate::{m, n::x}`, a `super::` chain that leaves the top-level
/// module, and a crate-root name `lib.rs` re-exports, placed in the
/// module it comes from. Comments, literals, `#[cfg(test)]` modules and
/// test-only files are not read.
///
/// **What it does not see**, being a text scan: a module reached
/// through a macro defined elsewhere, a `use` of a crate-root glob
/// inside a nested module (it is found at the top level only), and a
/// name `lib.rs` defines itself rather than re-exports (refused as
/// unplaceable).
#[test]
fn no_rdex_module_references_a_higher_layer() {
    let dir = workspace_root().join("rdex/src");
    let on_disk: BTreeSet<String> = std::fs::read_dir(&dir)
        .expect("reading rdex/src")
        .filter_map(Result::ok)
        .filter_map(|entry| {
            let path = entry.path();
            let name = path.file_name()?.to_str()?.to_string();
            if path.is_dir() {
                Some(name)
            } else {
                name.strip_suffix(".rs").map(str::to_string)
            }
        })
        .filter(|name| name != "lib")
        .collect();
    let lib = std::fs::read_to_string(dir.join("lib.rs")).expect("reading rdex/src/lib.rs");
    let reexports = crate_root_reexports(&lib);
    assert!(
        reexports.len() > 300 && reexports.get("PeImage").map(String::as_str) == Some("pe_image"),
        "read {} re-exports from rdex/src/lib.rs; the guard is not reading its pub use lines",
        reexports.len()
    );
    let sources: Vec<Source> = production_files_under(&dir)
        .into_iter()
        .filter_map(|path| {
            let text = std::fs::read_to_string(&path).expect("reading a source file");
            let text = production_part(&text)?;
            let path = path
                .strip_prefix(&dir)
                .expect("under rdex/src")
                .to_string_lossy()
                .replace('\\', "/");
            Some(Source { path, text })
        })
        .collect();
    let references: usize = sources
        .iter()
        .filter_map(|s| Some(root_references(&code_of(&s.text), module_of(&s.path)?.1).len()))
        .sum();
    assert!(
        sources.len() >= 60 && references > 500,
        "the scan read {} files and {references} crate-root references in rdex/src; it is not reading the code",
        sources.len()
    );
    let offences = layer_offences(
        RDEX_LAYERS,
        RDEX_CYCLES_ARGUED,
        &on_disk,
        &reexports,
        &sources,
    );
    assert!(
        offences.is_empty(),
        "{} offence(s) against the layers of rdex (RDEX_LAYERS in xtask/src/guards/layers.rs; foundation < readers < facts < execution < facade). A lower module that needs a higher one's item takes the item down to the lowest module that uses it, with a pub use at the old path; one that calls up is glue and moves up:\n{}",
        offences.len(),
        offences.join("\n")
    );
}

/// The table used by the injected cases below.
const INJECTED_LAYERS: &[(&str, usize)] = &[("low", 0), ("mid", 1), ("high", 2), ("other", 0)];

fn injected(sources: &[(&str, &str)]) -> Vec<String> {
    injected_with(&[], sources)
}

fn injected_with(argued: &[(&[&str], &str)], sources: &[(&str, &str)]) -> Vec<String> {
    let on_disk: BTreeSet<String> = INJECTED_LAYERS.iter().map(|(m, _)| m.to_string()).collect();
    let reexports = crate_root_reexports("pub use high::{Lofty, deep::{Deeper as Alias}};\n");
    let sources: Vec<Source> = sources
        .iter()
        .map(|(path, text)| Source {
            path: path.to_string(),
            text: production_part(text).unwrap_or_default(),
        })
        .collect();
    layer_offences(INJECTED_LAYERS, argued, &on_disk, &reexports, &sources)
}

/// Each form of an upward reference is found and named with its file,
/// line and both modules.
#[test]
fn every_form_of_an_upward_reference_is_found() {
    let cases = [
        (
            "low.rs",
            "fn a() {}\nuse crate::high::Thing;\n",
            "rdex/src/low.rs:2: low (layer 0 foundation) references high (layer 2 facts)",
        ),
        (
            "low.rs",
            "use crate::{\n    other,\n    mid::{A, B},\n};\n",
            "rdex/src/low.rs:1: low (layer 0 foundation) references mid (layer 1 readers)",
        ),
        (
            "low/inner/deep.rs",
            "use super::super::super::mid::Thing;\n",
            "rdex/src/low/inner/deep.rs:1: low (layer 0 foundation) references mid (layer 1 readers)",
        ),
        (
            "low/inner.rs",
            "fn f() -> super::super::high::T { todo!() }\n",
            "rdex/src/low/inner.rs:1: low (layer 0 foundation) references high (layer 2 facts)",
        ),
        (
            "low.rs",
            "mod nested {\n    use super::super::mid::X;\n}\n",
            "rdex/src/low.rs:2: low (layer 0 foundation) references mid (layer 1 readers)",
        ),
        (
            "low.rs",
            "fn f() { let x = crate::Lofty::new(); }\n",
            "rdex/src/low.rs:1: low (layer 0 foundation) references high (layer 2 facts)",
        ),
        (
            "low.rs",
            "use crate::Alias;\n",
            "rdex/src/low.rs:1: low (layer 0 foundation) references high (layer 2 facts)",
        ),
        (
            "low/mod.rs",
            "macro_rules! m { () => { $crate::mid::f() }; }\n",
            "rdex/src/low/mod.rs:1: low (layer 0 foundation) references mid (layer 1 readers)",
        ),
        (
            "low.rs",
            "fn f() {\n    #[cfg(test)]\n    crate::high::count();\n    crate::mid::g();\n}\n",
            "rdex/src/low.rs:4: low (layer 0 foundation) references mid (layer 1 readers)",
        ),
    ];
    for (path, text, expected) in cases {
        let offences = injected(&[(path, text)]);
        assert_eq!(offences, vec![expected.to_string()], "{path}:\n{text}");
    }
    // A glob from the crate root cannot be placed, and says so.
    let glob = injected(&[("low.rs", "use super::*;\n")]);
    assert!(glob.len() == 1 && glob[0].contains("crate::*"), "{glob:?}");
}

/// What is not a reference to a higher layer stays green: a mention in a
/// comment or a literal, a test module, a test-only file, a reference
/// downward or within the module, and a `super::` that stays inside it.
#[test]
fn what_is_not_an_upward_reference_is_not_reported() {
    let quiet = [
        (
            "low.rs",
            "// crate::high::Thing\n/// see [`crate::high`]\nfn f() {}\n",
        ),
        (
            "low.rs",
            "const S: &str = \"crate::high::Thing\";\nconst R: &str = r#\"use crate::{high};\"#;\n",
        ),
        (
            "low.rs",
            "fn f() {}\n#[cfg(test)]\nmod tests {\n    use crate::high::Thing;\n}\n",
        ),
        ("low/tests.rs", "#![cfg(test)]\nuse crate::high::Thing;\n"),
        (
            "low.rs",
            "fn f() {\n    #[cfg(test)]\n    crate::high::count();\n}\n#[cfg(test)]\n#[allow(dead_code)]\nfn helper() { crate::high::Thing::new(); }\n#[cfg(test)]\nuse crate::mid::X;\n",
        ),
        ("high.rs", "use crate::{low, mid::X};\n"),
        (
            "low/inner.rs",
            "use super::sibling;\nuse crate::low::x;\npub(super) fn f() {}\n",
        ),
        ("mid.rs", "use crate::other::Y;\n"),
        ("main.rs", "use rdex::high;\n"),
        ("lib.rs", "pub mod high;\n"),
    ];
    for (path, text) in quiet {
        assert_eq!(
            injected(&[(path, text)]),
            Vec::<String>::new(),
            "{path}:\n{text}"
        );
    }
}

/// A module on disk the table does not place, a table entry with no
/// module, and a cycle within one layer are each refused.
#[test]
fn an_unplaced_module_a_stale_entry_and_a_cycle_are_refused() {
    let on_disk: BTreeSet<String> = ["low", "mid", "high", "new"]
        .iter()
        .map(|m| m.to_string())
        .collect();
    let offences = layer_offences(INJECTED_LAYERS, &[], &on_disk, &BTreeMap::new(), &[]);
    assert_eq!(
        offences,
        vec![
            "rdex/src/new is a top-level module that RDEX_LAYERS does not place: give it a layer"
                .to_string(),
            "RDEX_LAYERS names other, which is not a top-level module of rdex/src: remove the line"
                .to_string(),
        ]
    );
    let cycle = injected(&[
        ("low.rs", "use crate::other::A;\n"),
        ("other.rs", "use crate::low::B;\n"),
    ]);
    assert_eq!(
        cycle,
        vec!["a cycle between top-level modules: low -> other -> low (one cycle of a strongly connected component of 2 modules: low other)".to_string()]
    );
}

/// An argued cycle is allowed only as exactly the component it names and
/// only within one layer; an entry the code no longer needs is refused.
#[test]
fn an_argued_cycle_is_held_to_its_component_and_its_layer() {
    let pair: &[(&str, &str)] = &[
        ("low.rs", "use crate::other::A;\n"),
        ("other.rs", "use crate::low::B;\n"),
    ];
    let argued: &[(&[&str], &str)] = &[(&["other", "low"], "why")];
    assert_eq!(injected_with(argued, pair), Vec::<String>::new());
    assert_eq!(
        injected_with(argued, &[]),
        vec!["RDEX_CYCLES_ARGUED lists other low, which is not a cycle of rdex's modules (or not exactly one): remove or correct the entry".to_string()]
    );
    let wider: &[(&str, &str)] = &[
        ("low.rs", "use crate::other::A;\n"),
        ("other.rs", "use crate::low::B;\nuse crate::mid::C;\n"),
        ("mid.rs", "use crate::low::D;\n"),
    ];
    let offences = injected_with(argued, wider);
    assert!(
        offences.iter().any(
            |o| o.starts_with("rdex/src/other.rs:2: other (layer 0 foundation) references mid")
        ) && offences
            .iter()
            .any(|o| o.starts_with("a cycle between top-level modules: ")
                && o.ends_with("modules: low mid other)"))
            && offences
                .iter()
                .any(|o| o.starts_with("RDEX_CYCLES_ARGUED lists other low")),
        "{offences:#?}"
    );
    let across: &[(&[&str], &str)] = &[(&["low", "mid", "other"], "why")];
    let offences = injected_with(across, wider);
    assert!(
        offences.iter().any(|o| o.starts_with(
            "RDEX_CYCLES_ARGUED allows the cycle low mid other, whose modules are not in one layer"
        )),
        "{offences:#?}"
    );
}
