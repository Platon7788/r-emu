//! `cargo run -p rdex --example heap_layouts -- <ntdll.pdb> [struct ...]`
//! (task K1): the heap manager's structure layouts out of an `ntdll` PDB.
//!
//! Prints every member of each named structure, with its offset, its type
//! and (for a bitfield) its bit position, in the order the PDB records them.
//! It is how the offset tables in `rdex/src/dump_heap/layout.rs` were read,
//! and how they are re-checked when a Windows build changes them: run it on
//! the new build's `ntdll.pdb` (x64) and `wntdll.pdb` (x86, the WOW64 one)
//! and compare. With no structure named, the set the heap walker reads.

use pdb::FallibleIterator;
use std::collections::HashMap;

const DEFAULT: &[&str] = &[
    "_HEAP",
    "_HEAP_SEGMENT",
    "_HEAP_ENTRY",
    "_HEAP_FREE_ENTRY",
    "_HEAP_VIRTUAL_ALLOC_ENTRY",
    "_HEAP_UCR_DESCRIPTOR",
    "_HEAP_LIST_LOOKUP",
    "_LFH_HEAP",
    "_HEAP_LOCAL_DATA",
    "_HEAP_LOCAL_SEGMENT_INFO",
    "_HEAP_SUBSEGMENT",
    "_HEAP_USERDATA_HEADER",
    "_HEAP_USERDATA_OFFSETS",
    "_RTL_BITMAP_EX",
    "_INTERLOCK_SEQ",
    "_HEAP_BUCKET",
    "_LFH_BLOCK_ZONE",
    "_SEGMENT_HEAP",
    "_PEB",
];

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(path) = args.first() else {
        eprintln!("usage: heap_layouts <ntdll.pdb> [struct ...]");
        std::process::exit(2);
    };
    let wanted: Vec<String> = if args.len() > 1 {
        args[1..].to_vec()
    } else {
        DEFAULT.iter().map(|s| (*s).to_string()).collect()
    };
    let file = std::fs::File::open(path).expect("open pdb");
    let mut pdb = pdb::PDB::open(file).expect("parse pdb");
    let tpi = pdb.type_information().expect("tpi");
    let mut finder = tpi.finder();
    let mut iter = tpi.iter();
    let mut full: HashMap<String, pdb::TypeIndex> = HashMap::new();
    while let Ok(Some(t)) = iter.next() {
        finder.update(&iter);
        match t.parse() {
            Ok(pdb::TypeData::Class(c)) if !c.properties.forward_reference() => {
                full.insert(c.name.to_string().into_owned(), t.index());
            }
            Ok(pdb::TypeData::Union(u)) if !u.properties.forward_reference() => {
                full.insert(u.name.to_string().into_owned(), t.index());
            }
            _ => {}
        }
    }
    // `--grep <text>`: the structure names and public symbols containing it.
    if wanted.first().map(String::as_str) == Some("--grep") {
        let needle = wanted.get(1).cloned().unwrap_or_default();
        let mut names: Vec<&String> = full.keys().filter(|n| n.contains(&needle)).collect();
        names.sort();
        for n in names {
            println!("type {n}");
        }
        let address_map = pdb.address_map().expect("address map");
        let symbols = pdb.global_symbols().expect("globals");
        let mut it = symbols.iter();
        while let Ok(Some(s)) = it.next() {
            if let Ok(pdb::SymbolData::Public(p)) = s.parse()
                && p.name.to_string().contains(&needle)
            {
                println!(
                    "public {} at rva {:?}",
                    p.name,
                    p.offset.to_rva(&address_map).map(|r| r.0)
                );
            }
            if let Ok(pdb::SymbolData::Data(d)) = s.parse()
                && d.name.to_string().contains(&needle)
            {
                println!("data {} at {:?} type {:?}", d.name, d.offset, d.type_index);
            }
        }
        return;
    }
    let data = |i: pdb::TypeIndex| finder.find(i).ok().and_then(|t| t.parse().ok());
    let name_of = |i: pdb::TypeIndex| -> String { type_name(&data, i, 0) };
    for name in &wanted {
        let Some(&index) = full.get(name) else {
            println!("{name}: not in this PDB");
            continue;
        };
        let (size, fields) = match data(index) {
            Some(pdb::TypeData::Class(c)) => (c.size, c.fields),
            Some(pdb::TypeData::Union(u)) => (u.size, Some(u.fields)),
            _ => continue,
        };
        println!("{name} size {size:#x}");
        let mut list = fields;
        let mut hops = 0;
        while let Some(at) = list {
            hops += 1;
            if hops > 64 {
                break;
            }
            let Some(pdb::TypeData::FieldList(f)) = data(at) else {
                break;
            };
            for field in &f.fields {
                if let pdb::TypeData::Member(m) = field {
                    let ty = match data(m.field_type) {
                        Some(pdb::TypeData::Bitfield(b)) => format!(
                            "{} bit {}:{}",
                            name_of(b.underlying_type),
                            b.position,
                            b.length
                        ),
                        _ => name_of(m.field_type),
                    };
                    println!("  +{:#05x} {} : {}", m.offset, m.name, ty);
                }
            }
            list = f.continuation;
        }
    }
}

fn type_name<'t>(
    data: &dyn Fn(pdb::TypeIndex) -> Option<pdb::TypeData<'t>>,
    i: pdb::TypeIndex,
    depth: u32,
) -> String {
    if depth > 8 {
        return "?".into();
    }
    match data(i) {
        Some(pdb::TypeData::Primitive(p)) => {
            let base = format!("{:?}", p.kind);
            if p.indirection.is_some() {
                format!("{base}*")
            } else {
                base
            }
        }
        Some(pdb::TypeData::Pointer(p)) => {
            format!("{}*", type_name(data, p.underlying_type, depth + 1))
        }
        Some(pdb::TypeData::Modifier(m)) => type_name(data, m.underlying_type, depth + 1),
        Some(pdb::TypeData::Class(c)) => c.name.to_string().into_owned(),
        Some(pdb::TypeData::Union(u)) => u.name.to_string().into_owned(),
        Some(pdb::TypeData::Enumeration(e)) => e.name.to_string().into_owned(),
        Some(pdb::TypeData::Array(a)) => format!(
            "{}[{:#x} bytes]",
            type_name(data, a.element_type, depth + 1),
            a.dimensions.last().copied().unwrap_or(0)
        ),
        Some(pdb::TypeData::Procedure(_)) => "fn".into(),
        _ => format!("{i:?}"),
    }
}
