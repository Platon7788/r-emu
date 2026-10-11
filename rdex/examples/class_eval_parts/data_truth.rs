//! The data truth of one image (task K3a, plan K3 of
//! `docs/superpowers/plans/2026-10-09-k3-data-map.md`): what the K3 data map
//! is measured against, read from the PDB's symbol and type records. The
//! records are documented in `tests/class_witness/eval.rs`; this file only
//! writes them.
//!
//! * `gdata`: every `S_GDATA32`, `S_LDATA32`, `S_GTHREAD32` and
//!   `S_LTHREAD32`, with its section, its type's size and text, its item kind
//!   (the K3 facade's `ItemKind`, read off the type), its class for a class
//!   or a class array, the width of its base type, and whether the witness's
//!   own object file contributed it (`own`, from the DBI section
//!   contributions; `-` when no source file was named).
//! * `pubdata`: every `S_PUB32` outside executable sections that is not a
//!   string literal or an import slot (those have their own records).
//! * `crt` and `crtentry`: the `__x?_a`/`__x?_z` brackets of each CRT table
//!   and every slot between them, read from the image.
//! * `tls`: each non-null entry of the `__xl` table, the TLS callbacks.
//! * `init` and `atexit`: each `` `dynamic initializer for '…'' `` and
//!   `` `dynamic atexit destructor for '…'' `` procedure with the global it
//!   serves (by the global's name in the procedure's name), and each
//!   function a witness line marks `// @atexit <name>`.
//! * `atexit` with `source=crt` (task K3e-R1): each registration the CRT's
//!   own initializers make, read from the PDB and the call site, never
//!   listed by hand (see [`crt_atexit_lines`]).
//! * `string`: each `??_C@` literal, its encoding and byte count from the
//!   mangled name.
//! * `imp`: each `__imp_` slot.

use super::{Symbols, Types};
use pdb::FallibleIterator;
use rdex::pe_image::PeImage;
use std::collections::{BTreeMap, BTreeSet};

/// `IMAGE_SCN_MEM_EXECUTE`.
const SCN_MEM_EXECUTE: u32 = 0x2000_0000;
/// The most slots read between one CRT table's brackets: a ceiling on a
/// hostile PDB, far above any real table (measured 2026-10-09: the largest
/// in the sixteen globals witness builds is `__xc`, 8 slots; the /MT
/// builds' `__xi` has 7).
const MAX_CRT_SLOTS: u32 = 4096;
/// How many modifier records are peeled off a data symbol's type.
const MAX_PEEL: u32 = 8;
/// The instructions the CRT `atexit` derivation decodes in all, over every
/// CRT initializer: a ceiling on a hostile PDB's procedure lengths, far
/// above the witness's (measured 2026-10-09: the CRT initializers of the
/// sixteen globals builds hold a few hundred instructions in all).
const MAX_CRT_ATEXIT_INSTRUCTIONS: u32 = 1 << 20;
/// The bytes of one CRT initializer the derivation decodes at most.
const MAX_CRT_INITIALIZER_BYTES: u32 = 64 * 1024;
/// The CRT functions whose first argument is the function they register
/// for the process's exit (the K3 design's `atexit` family, as the data map
/// reads it: `_register_onexit_function` takes a table first and is not
/// among them).
const ATEXIT_FAMILY: &[&str] = &["atexit", "_onexit", "_crt_atexit", "__dllonexit"];

/// One data symbol, before it is written.
struct DataSymbol {
    rva: u32,
    name: String,
    scope: &'static str,
    type_index: pdb::TypeIndex,
}

/// What a data symbol's type makes it, in the K3 facade's item kinds.
struct Shape {
    kind: &'static str,
    class: Option<String>,
    count: Option<u64>,
    /// The size of the base type: the element's for an array.
    width: Option<u64>,
    /// The type's text where `Types::name` does not give it: an array's,
    /// with its element count.
    text: Option<String>,
}

/// The CRT bracket a name is (`__xc_a` -> (`c`, `a`)), with the x86 C
/// decoration's extra leading underscore allowed.
fn crt_bracket(name: &str) -> Option<(char, char)> {
    let rest = name
        .strip_prefix("___x")
        .or_else(|| name.strip_prefix("__x"))?;
    let mut chars = rest.chars();
    let group = chars.next()?;
    let (Some('_'), Some(end), None) = (chars.next(), chars.next(), chars.next()) else {
        return None;
    };
    (group.is_ascii_lowercase() && (end == 'a' || end == 'z')).then_some((group, end))
}

/// A header-stated structure the CRT names: the TLS directory and the load
/// configuration.
fn is_structure(name: &str) -> bool {
    matches!(
        name.trim_start_matches('_'),
        "tls_used" | "load_config_used"
    )
}

/// The item kind of a name alone, when the name settles it.
fn kind_of_name(name: &str) -> Option<&'static str> {
    if crt_bracket(name).is_some() {
        Some("crt-bracket")
    } else if is_structure(name) {
        Some("structure")
    } else if name.starts_with("??_7") || name.contains("`vftable'") {
        Some("vtable")
    } else if name.starts_with("??_R") || name.contains("`RTTI ") {
        Some("rtti")
    } else {
        None
    }
}

fn shape_of(types: &Types<'_>, index: pdb::TypeIndex) -> Shape {
    let mut at = index;
    for _ in 0..MAX_PEEL {
        match types.data(at) {
            Some(pdb::TypeData::Modifier(m)) => at = m.underlying_type,
            _ => break,
        }
    }
    let is_pointer = |i: pdb::TypeIndex| {
        let mut i = i;
        for _ in 0..MAX_PEEL {
            match types.data(i) {
                Some(pdb::TypeData::Modifier(m)) => i = m.underlying_type,
                Some(pdb::TypeData::Pointer(_)) => return true,
                Some(pdb::TypeData::Primitive(p)) => return p.indirection.is_some(),
                _ => return false,
            }
        }
        false
    };
    let class_key = |i: pdb::TypeIndex| {
        let mut i = i;
        for _ in 0..MAX_PEEL {
            match types.data(i) {
                Some(pdb::TypeData::Modifier(m)) => i = m.underlying_type,
                Some(pdb::TypeData::Class(_) | pdb::TypeData::Union(_)) => return types.key_of(i),
                _ => return None,
            }
        }
        None
    };
    match types.data(at) {
        Some(pdb::TypeData::Class(_) | pdb::TypeData::Union(_)) => Shape {
            kind: "global-class",
            class: types.key_of(at),
            count: None,
            width: None,
            text: None,
        },
        Some(pdb::TypeData::Array(a)) => {
            // A multi-dimensional array is an array of arrays (task K3h:
            // `const char* const strings[4][4]` was read as 4 elements of
            // 32 bytes, so its pointers were judged against a 32-byte
            // element): the element is the innermost type that is not an
            // array, and the count is over it. `sizes` holds each level's
            // size in bytes, outermost first.
            let total = u64::from(a.dimensions.last().copied().unwrap_or(0));
            let mut sizes = vec![total];
            let mut element_type = a.element_type;
            for _ in 0..MAX_PEEL {
                // A modifier is peeled only off an inner array: on the
                // element itself it is part of the element's text.
                let inner = match types.data(element_type) {
                    Some(pdb::TypeData::Modifier(m)) => match types.data(m.underlying_type) {
                        Some(pdb::TypeData::Array(inner)) => inner,
                        _ => break,
                    },
                    Some(pdb::TypeData::Array(inner)) => inner,
                    _ => break,
                };
                sizes.push(u64::from(inner.dimensions.last().copied().unwrap_or(0)));
                element_type = inner.element_type;
            }
            let element = types.size(element_type, 0);
            // The record states the array's size in bytes; the text
            // states the element count of each dimension (`Types::name`
            // keeps the bytes, as the class truth's `field` records were
            // written with them).
            let count = (element > 0).then(|| total / element);
            sizes.push(element);
            let dims: Option<Vec<u64>> = sizes
                .windows(2)
                .map(|w| (w[1] > 0).then(|| w[0] / w[1]))
                .collect();
            let text = dims.map(|dims| {
                let dims: String = dims.iter().map(|d| format!("[{d}]")).collect();
                format!("{}{dims}", types.name(element_type, 0))
            });
            let (kind, class, width) = if let Some(key) = class_key(element_type) {
                ("global-class-array", Some(key), None)
            } else if is_pointer(element_type) {
                ("pointer-table", None, Some(element))
            } else {
                ("global", None, Some(element))
            };
            Shape {
                kind,
                class,
                count,
                width,
                text,
            }
        }
        _ => Shape {
            kind: if is_pointer(at) { "pointer" } else { "global" },
            class: None,
            count: None,
            width: Some(types.size(at, 0)),
            text: None,
        },
    }
}

/// The section holding `rva`, by name.
fn section_of(image: &PeImage, rva: u32) -> String {
    image
        .sections()
        .iter()
        .find(|s| rva >= s.rva && rva - s.rva < s.mapped_size.max(s.virtual_size))
        .map_or_else(|| "-".to_string(), |s| s.name.clone())
}

fn is_executable(image: &PeImage, rva: u32) -> bool {
    image
        .sections()
        .iter()
        .find(|s| rva >= s.rva && rva - s.rva < s.mapped_size.max(s.virtual_size))
        .is_some_and(|s| s.characteristics & SCN_MEM_EXECUTE != 0)
}

/// `??_C@_0BA@…`: the encoding (`_0` narrow, `_1` wide) and the byte count,
/// NUL included, in MSVC's number encoding (a digit `d` is `d + 1`; letters
/// `A`..`P` are hex digits ended by `@`).
fn string_literal(name: &str) -> (&'static str, Option<u64>) {
    let Some(rest) = name.strip_prefix("??_C@_") else {
        return ("?", None);
    };
    let mut chars = rest.chars();
    let encoding = match chars.next() {
        Some('0') => "narrow",
        Some('1') => "wide",
        _ => return ("?", None),
    };
    let tail: String = chars.collect();
    let mut digits = tail.chars();
    let bytes = match digits.next() {
        Some(d @ '0'..='9') => Some(u64::from(d as u8 - b'0') + 1),
        Some(first @ 'A'..='P') => {
            let mut value = u64::from(first as u8 - b'A');
            let mut ended = false;
            for c in digits {
                match c {
                    '@' => {
                        ended = true;
                        break;
                    }
                    'A'..='P' => value = value * 16 + u64::from(c as u8 - b'A'),
                    _ => break,
                }
            }
            ended.then_some(value)
        }
        _ => None,
    };
    (encoding, bytes)
}

/// The global a `` ns::`dynamic initializer for 'g'' `` procedure serves,
/// qualified as the data symbols name it: the PDB quotes the bare name and
/// puts the global's scope in front of the backquote (measured 2026-10-09,
/// cl 19.51: `` gw::`dynamic initializer for 'g_inline'' `` for
/// `gw::g_inline`).
fn quoted_global(name: &str, marker: &str) -> Option<String> {
    let (scope, rest) = name.split_once(marker)?;
    let end = rest.rfind("''")?;
    let bare = &rest[..end];
    let scope = scope.trim_end_matches('`').trim_end_matches("::");
    Some(if scope.is_empty() {
        bare.to_string()
    } else {
        format!("{scope}::{bare}")
    })
}

/// The data symbols, the section contributions' owner of each RVA range,
/// and the witness's own module indices.
struct PdbData {
    symbols: Vec<DataSymbol>,
    /// (start, end, module index), sorted by start.
    contributions: Vec<(u32, u32, usize)>,
    own_modules: BTreeSet<usize>,
}

fn read_pdb_data(
    pdb: &mut pdb::PDB<'_, std::fs::File>,
    image: &PeImage,
    own_stem: Option<&str>,
) -> Result<PdbData, String> {
    let map = pdb.address_map().map_err(|e| e.to_string())?;
    let tls_template = image
        .tls_directory()
        .ok()
        .flatten()
        .and_then(|d| d.raw_data_start.checked_sub(image.base()))
        .and_then(|r| u32::try_from(r).ok());
    let mut symbols = Vec::new();
    let mut push = |symbol: pdb::SymbolData<'_>| match symbol {
        pdb::SymbolData::Data(d) => {
            if let Some(rva) = d.offset.to_rva(&map) {
                symbols.push(DataSymbol {
                    rva: rva.0,
                    name: d.name.to_string().into_owned(),
                    scope: if d.global { "global" } else { "local" },
                    type_index: d.type_index,
                });
            }
        }
        pdb::SymbolData::ThreadStorage(t) => {
            // A thread-local's offset counts from the TLS template's start,
            // not from the section the record names (measured 2026-10-09 on
            // the x64 /O2 /MD globals witness: `.tls` merged into `.rdata`,
            // the template at 0x3f98, `t_dynamic` at offset 4, which the
            // section mapping put at 0x3004 and its public at 0x3f9c).
            if let Some(start) = tls_template {
                symbols.push(DataSymbol {
                    rva: start.saturating_add(t.offset.offset),
                    name: t.name.to_string().into_owned(),
                    scope: "tls",
                    type_index: t.type_index,
                });
            }
        }
        _ => {}
    };
    let globals = pdb.global_symbols().map_err(|e| e.to_string())?;
    let mut iter = globals.iter();
    while let Ok(Some(symbol)) = iter.next() {
        if let Ok(data) = symbol.parse() {
            push(data);
        }
    }
    let dbi = pdb.debug_information().map_err(|e| e.to_string())?;
    let mut own_modules = BTreeSet::new();
    let mut module_list = Vec::new();
    let mut modules = dbi.modules().map_err(|e| e.to_string())?;
    while let Ok(Some(module)) = modules.next() {
        module_list.push(module);
    }
    for (index, module) in module_list.iter().enumerate() {
        let object = module.object_file_name().to_ascii_lowercase();
        let file = object.rsplit(['\\', '/']).next().unwrap_or("");
        if own_stem.is_some_and(|stem| file == format!("{stem}.obj")) {
            own_modules.insert(index);
        }
        let Ok(Some(info)) = pdb.module_info(module) else {
            continue;
        };
        if let Ok(mut module_symbols) = info.symbols() {
            while let Ok(Some(symbol)) = module_symbols.next() {
                if let Ok(data) = symbol.parse() {
                    push(data);
                }
            }
        }
    }
    let mut contributions = Vec::new();
    let mut iter = dbi.section_contributions().map_err(|e| e.to_string())?;
    while let Ok(Some(c)) = iter.next() {
        if let Some(rva) = c.offset.to_rva(&map) {
            contributions.push((rva.0, rva.0.saturating_add(c.size), c.module));
        }
    }
    contributions.sort_unstable();
    // Several records per (address, name) are kept here: which one the
    // truth states is `one_record_per_symbol`'s, with the types.
    Ok(PdbData {
        symbols,
        contributions,
        own_modules,
    })
}

/// One record per (address, name), chosen by the record's type rather than
/// by where it lies in the PDB, and in (address, name) order.
///
/// A symbol in the globals stream and in its module's stream is one
/// symbol. The globals stream can also hold several `S_GDATA32` records for
/// one global with different types: one per declaration the linker saw
/// (measured 2026-10-09 on the sixteen globals witness builds:
/// `extern T __xc_a[]` beside the CRT's `T __xc_a[] = {..}`, the
/// `<unnamed-tag>` and the `uintptr_t` of `__security_cookie`, `int` and
/// `const int` of `__scrt_ucrt_dll_is_in_use`), and their order in the
/// stream differs from one link of the same objects to the next while the
/// image stays byte-identical. Taking the first made the truth flip between
/// rebuilds. The rule: the record whose type is **largest** wins (the
/// storage at the address holds the largest type any record states, and an
/// incomplete `[]` declaration states 0 bytes; `__security_cookie`'s 64-byte
/// `<unnamed-tag>` is borne out by `__security_cookie_complement` starting
/// 64 bytes after it on every build); among types of equal size,
/// the one whose type text sorts first (an arbitrary but fixed choice: `const
/// int` over `int`); then the global scope over the local one.
fn one_record_per_symbol(symbols: &mut Vec<DataSymbol>, types: &Types<'_>) {
    let key = |s: &DataSymbol| {
        (
            s.rva,
            s.name.clone(),
            std::cmp::Reverse(types.size(s.type_index, 0)),
            types.name(s.type_index, 0),
            s.scope,
        )
    };
    let mut keyed: Vec<_> = symbols.drain(..).map(|s| (key(&s), s)).collect();
    keyed.sort_by(|a, b| a.0.cmp(&b.0));
    keyed.dedup_by(|later, first| (later.0.0, &later.0.1) == (first.0.0, &first.0.1));
    symbols.extend(keyed.into_iter().map(|(_, s)| s));
}

/// The data truth records of one image, and notes on what was measured on
/// the way.
pub(crate) fn data_lines(
    pdb: &mut pdb::PDB<'_, std::fs::File>,
    image: &PeImage,
    types: &Types<'_>,
    symbols: &Symbols,
    source: Option<(&str, &str)>,
) -> Result<(Vec<String>, Vec<String>), String> {
    let ptr: u32 = if image.is_64_bit() { 8 } else { 4 };
    let own_stem = source.map(|(stem, _)| stem);
    let mut data = read_pdb_data(pdb, image, own_stem)?;
    one_record_per_symbol(&mut data.symbols, types);
    let own = |rva: u32| -> &'static str {
        if own_stem.is_none() {
            return "-";
        }
        let at = data
            .contributions
            .partition_point(|(start, _, _)| *start <= rva);
        let hit = at
            .checked_sub(1)
            .map(|i| data.contributions[i])
            .filter(|(_, end, _)| rva < *end);
        match hit {
            Some((_, _, module)) if data.own_modules.contains(&module) => "1",
            _ => "0",
        }
    };
    let read = |at: u32| -> Option<u64> {
        if ptr == 8 {
            image.image().read_u64(at as usize)
        } else {
            image.image().read_u32(at as usize).map(u64::from)
        }
    };
    let name_at = |rva: u32| -> String {
        if let Some(n) = symbols.procedures.get(&rva).and_then(|v| v.first()) {
            return n.clone();
        }
        symbols
            .publics
            .get(&rva)
            .and_then(|v| v.first())
            .cloned()
            .unwrap_or_else(|| "-".to_string())
    };
    let mut out = Vec::new();
    let mut notes = Vec::new();

    // The brackets, named by a data symbol or else by a public.
    let mut brackets: BTreeMap<char, (Option<u32>, Option<u32>)> = BTreeMap::new();
    let publics = symbols
        .publics
        .iter()
        .flat_map(|(rva, names)| names.iter().map(move |n| (*rva, n.as_str())));
    for (rva, name) in data
        .symbols
        .iter()
        .map(|s| (s.rva, s.name.as_str()))
        .chain(publics)
    {
        if let Some((group, end)) = crt_bracket(name) {
            let entry = brackets.entry(group).or_default();
            let slot = if end == 'a' {
                &mut entry.0
            } else {
                &mut entry.1
            };
            slot.get_or_insert(rva);
        }
    }
    // A datum strictly between a table's brackets is one of its slots
    // (`g$initializer$`, a `__declspec(allocate(".CRT$XIU"))` entry): judged
    // as part of its table, like the brackets.
    let in_table = |rva: u32| {
        brackets
            .values()
            .any(|(a, z)| matches!((a, z), (Some(a), Some(z)) if *a < rva && rva < *z))
    };

    // The field layout of every aggregate a data symbol's type reaches (task
    // K3h): `layout` and `member` records, and each aggregate global's key.
    let roots: Vec<pdb::TypeIndex> = data.symbols.iter().map(|s| s.type_index).collect();
    let (layouts, layout_of) = layouts(types, &roots);

    // gdata.
    let mut by_name: BTreeMap<&str, BTreeSet<u32>> = BTreeMap::new();
    for (i, s) in data.symbols.iter().enumerate() {
        by_name.entry(s.name.as_str()).or_default().insert(s.rva);
        let shape = shape_of(types, s.type_index);
        let kind = kind_of_name(&s.name).unwrap_or(if in_table(s.rva) {
            "crt-entry"
        } else {
            shape.kind
        });
        let dash = |v: Option<u64>| v.map_or_else(|| "-".to_string(), |v| v.to_string());
        let type_text = shape
            .text
            .clone()
            .unwrap_or_else(|| types.name(s.type_index, 0));
        out.push(format!(
            "gdata\t{:08x}\t{}\tscope={}\tsection={}\tsize={}\tkind={kind}\tclass={}\tcount={}\twidth={}\town={}\tlayout={}\ttype={}",
            s.rva,
            s.name,
            s.scope,
            section_of(image, s.rva),
            types.size(s.type_index, 0),
            shape.class.as_deref().unwrap_or("-"),
            dash(shape.count),
            dash(shape.width),
            own(s.rva),
            layout_of.get(&i).map_or("-", String::as_str),
            type_text,
        ));
    }
    out.extend(layouts.lines);
    notes.extend(layouts.notes);

    // The publics: data publics, string literals, import slots.
    let (mut strings, mut imports) = (0usize, 0usize);
    for (&rva, names) in &symbols.publics {
        for name in names {
            if name.starts_with("__imp_") {
                imports += 1;
                out.push(format!("imp\t{rva:08x}\t{name}"));
                continue;
            }
            if is_executable(image, rva) {
                continue;
            }
            if name.starts_with("??_C@") {
                strings += 1;
                let (encoding, bytes) = string_literal(name);
                out.push(format!(
                    "string\t{rva:08x}\t{name}\tencoding={encoding}\tbytes={}",
                    bytes.map_or_else(|| "?".to_string(), |b| b.to_string())
                ));
                continue;
            }
            let kind = kind_of_name(name).unwrap_or_else(|| {
                if in_table(rva) {
                    "crt-entry"
                } else if name.starts_with('?') && name.contains("@@3") {
                    // `?name@scope@@3<type>`: a mangled C++ datum states its
                    // type.
                    "global"
                } else {
                    "public"
                }
            });
            out.push(format!(
                "pubdata\t{rva:08x}\t{name}\tsection={}\tkind={kind}\town={}",
                section_of(image, rva),
                own(rva)
            ));
        }
    }

    // The CRT tables: each bracket pair, and every slot between.
    let mut tls_callbacks = BTreeSet::new();
    // The initializers of `__xi` and `__xc`, in slot order (task K3e-R1).
    let mut initializers: Vec<u32> = Vec::new();
    for (group, (a, z)) in &brackets {
        let (Some(a), Some(z)) = (*a, *z) else {
            notes.push(format!("crt `__x{group}`: only one bracket is named"));
            continue;
        };
        if z < a || (z - a) % ptr != 0 {
            notes.push(format!(
                "crt `__x{group}`: brackets {a:08x}..{z:08x} are not a whole number of slots apart"
            ));
            continue;
        }
        let slots = ((z - a) / ptr).saturating_sub(1).min(MAX_CRT_SLOTS);
        out.push(format!(
            "crt\t{group}\ta={a:08x}\tz={z:08x}\tslots={slots}\tsection={}",
            section_of(image, a)
        ));
        for i in 1..=slots {
            let slot = a + i * ptr;
            let target = read(slot)
                .filter(|w| *w != 0)
                .and_then(|w| w.checked_sub(image.base()))
                .and_then(|r| u32::try_from(r).ok());
            let (target_text, name) = match target {
                Some(t) => (format!("{t:08x}"), name_at(t)),
                None => ("-".to_string(), "-".to_string()),
            };
            out.push(format!(
                "crtentry\t{group}\t{slot:08x}\ttarget={target_text}\tname={name}"
            ));
            if *group == 'l'
                && let Some(t) = target
            {
                tls_callbacks.insert(t);
                out.push(format!("tls\t{t:08x}\tslot={slot:08x}\tname={name}"));
            }
            if matches!(group, 'i' | 'c')
                && let Some(t) = target
            {
                initializers.push(t);
            }
        }
    }
    // The TLS directory's own array, beside the `__xl` table: the two are
    // one list in a linked image, and a difference is noted, not hidden.
    if let Ok(directory) = image.tls_callbacks() {
        let listed: BTreeSet<u32> = directory
            .iter()
            .filter_map(|va| va.checked_sub(image.base()))
            .filter_map(|r| u32::try_from(r).ok())
            .collect();
        if listed != tls_callbacks {
            notes.push(format!(
                "the TLS directory lists {} callbacks, the `__xl` table {}",
                listed.len(),
                tls_callbacks.len()
            ));
        }
    }

    // The dynamic initializers and the atexit destructors.
    let global_at = |global: &str| -> String {
        match by_name.get(global).map(|s| s.iter().collect::<Vec<_>>()) {
            Some(v) if v.len() == 1 => format!("{:08x}", v[0]),
            _ => "-".to_string(),
        }
    };
    for (&rva, names) in &symbols.procedures {
        for name in names {
            for (record, marker) in [
                ("init", "dynamic initializer for '"),
                ("atexit", "dynamic atexit destructor for '"),
            ] {
                let Some(global) = quoted_global(name, marker) else {
                    continue;
                };
                let source = if record == "atexit" {
                    "\tsource=destructor"
                } else {
                    ""
                };
                out.push(format!(
                    "{record}\t{rva:08x}\t{}{source}\tglobal={global}\tname={name}",
                    global_at(&global)
                ));
            }
        }
    }
    if let Some((_, text)) = source {
        for line in text.lines() {
            let Some((code, marker)) = line.split_once("// @atexit ") else {
                continue;
            };
            if code.trim().is_empty() || code.trim().starts_with("//") {
                continue;
            }
            let wanted = marker.trim();
            let hits: Vec<u32> = symbols
                .procedures
                .iter()
                .filter(|(_, names)| names.iter().any(|n| n == wanted))
                .map(|(rva, _)| *rva)
                .collect();
            match hits[..] {
                [rva] => out.push(format!(
                    "atexit\t{rva:08x}\t-\tsource=explicit\tglobal=-\tname={wanted}"
                )),
                _ => notes.push(format!(
                    "`// @atexit {wanted}`: {} procedures of that name",
                    hits.len()
                )),
            }
        }
    }
    // The CRT's own registrations: in the CRT's initializers (those no
    // object of the witness contributed), each call of an `atexit`-family
    // function with a function the PDB names as its argument.
    let crt_initializers: Vec<u32> = initializers
        .iter()
        .copied()
        .filter(|t| own(*t) == "0")
        .collect();
    let registered: BTreeSet<u32> = out
        .iter()
        .filter_map(|line| line.strip_prefix("atexit\t"))
        .filter_map(|rest| u32::from_str_radix(rest.get(..8)?, 16).ok())
        .collect();
    let (crt_lines, crt_notes) = crt_atexit_lines(image, symbols, &crt_initializers, &registered);
    out.extend(crt_lines);
    notes.extend(crt_notes);
    notes.push(format!(
        "data truth: {} data symbols, {strings} string literals, {imports} import slots, {} CRT tables",
        data.symbols.len(),
        brackets.len()
    ));
    Ok((out, notes))
}

/// Whether `name` (a procedure, a thunk, a public or an import slot's
/// `__imp_` public, with or without the x86 C decoration's underscore) is
/// one of the [`ATEXIT_FAMILY`].
fn atexit_family(name: &str) -> bool {
    let bare = name.strip_prefix("__imp_").unwrap_or(name);
    ATEXIT_FAMILY.contains(&bare)
        || bare
            .strip_prefix('_')
            .is_some_and(|b| ATEXIT_FAMILY.contains(&b))
}

/// The names the PDB gives the code at `rva`: its procedures, thunks and
/// publics.
fn names_at(symbols: &Symbols, rva: u32) -> Vec<&str> {
    symbols
        .procedures
        .get(&rva)
        .into_iter()
        .chain(symbols.publics.get(&rva))
        .flatten()
        .map(String::as_str)
        .chain(
            symbols
                .thunks
                .iter()
                .filter(|(at, _)| *at == rva)
                .map(|(_, n)| n.as_str()),
        )
        .collect()
}

/// The `atexit` registrations the CRT's own initializers make (task
/// K3e-R1): one `atexit <function> - source=crt` row per function, derived,
/// never listed by hand.
///
/// For each CRT initializer (a `__xi` or `__xc` entry no object of the
/// witness contributed, e.g. `pre_c_initialization`), the code its PDB
/// procedure record spans is decoded. A direct call or jump whose target
/// the PDB names as an [`ATEXIT_FAMILY`] function (by its procedure, its
/// thunk or its public; through a `jmp [slot]` stub or a `call [slot]`,
/// by the slot's `__imp_` public) is a registration; its first argument is
/// the constant the straight line before it loads (x64: `lea rcx, [rip+X]`
/// or `mov ecx, X`; x86: the last `push X`), and the row is written when
/// that argument is the start of a procedure the PDB names. A function
/// already registered by another row (`registered`) is not repeated. The
/// decode is held to [`MAX_CRT_ATEXIT_INSTRUCTIONS`] in all, charged before
/// each instruction, and each initializer to [`MAX_CRT_INITIALIZER_BYTES`].
fn crt_atexit_lines(
    image: &PeImage,
    symbols: &Symbols,
    initializers: &[u32],
    registered: &BTreeSet<u32>,
) -> (Vec<String>, Vec<String>) {
    use iced_x86::{Decoder, DecoderOptions, FlowControl, Mnemonic, OpKind, Register};
    let base = image.base();
    let is_64 = image.is_64_bit();
    let bitness = if is_64 { 64 } else { 32 };
    let rva_of = |va: u64| va.checked_sub(base).and_then(|r| u32::try_from(r).ok());
    // The names of the code a direct transfer at `target` reaches: its own,
    // or, through a `jmp [slot]` stub, the slot's.
    let callee_names = |target: u32| -> Vec<&str> {
        let mut names = names_at(symbols, target);
        let stub = image
            .image()
            .get(target as usize..(target as usize).saturating_add(16))
            .and_then(|bytes| {
                let ip = base.checked_add(u64::from(target))?;
                let jump = Decoder::with_ip(bitness, &bytes, ip, DecoderOptions::NONE).decode();
                (jump.mnemonic() == Mnemonic::Jmp && jump.op0_kind() == OpKind::Memory)
                    .then(|| {
                        if jump.is_ip_rel_memory_operand() {
                            jump.ip_rel_memory_address()
                        } else {
                            jump.memory_displacement64()
                        }
                    })
                    .and_then(rva_of)
            });
        if let Some(slot) = stub {
            names.extend(names_at(symbols, slot));
        }
        names
    };
    let mut out = Vec::new();
    let mut notes = Vec::new();
    let mut written: BTreeSet<u32> = registered.clone();
    let mut budget = MAX_CRT_ATEXIT_INSTRUCTIONS;
    let mut seen: BTreeSet<u32> = BTreeSet::new();
    'initializers: for &start in initializers {
        if !seen.insert(start) {
            continue;
        }
        let Some(&length) = symbols.procedure_lengths.get(&start) else {
            notes.push(format!(
                "crt atexit: the initializer at {start:08x} has no procedure record; not read"
            ));
            continue;
        };
        let length = length.min(MAX_CRT_INITIALIZER_BYTES);
        let (Some(end), Some(ip)) = (
            start.checked_add(length),
            base.checked_add(u64::from(start)),
        ) else {
            continue;
        };
        let Some(bytes) = image.image().get(start as usize..end as usize) else {
            continue;
        };
        let initializer = names_at(symbols, start)
            .first()
            .map_or_else(|| "-".to_string(), |n| (*n).to_string());
        let mut decoder = Decoder::with_ip(bitness, &bytes, ip, DecoderOptions::NONE);
        let mut rcx: Option<u64> = None;
        let mut pushed: Vec<Option<u64>> = Vec::new();
        while decoder.can_decode() {
            // A unit of work is charged before it is done.
            let Some(left) = budget.checked_sub(1) else {
                notes.push(format!(
                    "crt atexit: the decode reached MAX_CRT_ATEXIT_INSTRUCTIONS ({MAX_CRT_ATEXIT_INSTRUCTIONS}); the initializers past {start:08x} are not read"
                ));
                break 'initializers;
            };
            budget = left;
            let insn = decoder.decode();
            if insn.is_invalid() {
                break;
            }
            match insn.flow_control() {
                FlowControl::Call | FlowControl::UnconditionalBranch => {
                    let names: Vec<&str> = match insn.op0_kind() {
                        OpKind::NearBranch64 | OpKind::NearBranch32 => {
                            rva_of(insn.near_branch_target()).map_or_else(Vec::new, callee_names)
                        }
                        OpKind::Memory => {
                            let slot = if insn.is_ip_rel_memory_operand() {
                                insn.ip_rel_memory_address()
                            } else {
                                insn.memory_displacement64()
                            };
                            rva_of(slot).map_or_else(Vec::new, |s| names_at(symbols, s))
                        }
                        _ => Vec::new(),
                    };
                    let argument = if is_64 {
                        rcx
                    } else {
                        pushed.last().copied().flatten()
                    };
                    if names.iter().any(|n| atexit_family(n))
                        && let Some(function) = argument.and_then(rva_of)
                        && let Some(name) =
                            symbols.procedures.get(&function).and_then(|v| v.first())
                        && written.insert(function)
                    {
                        let site = rva_of(insn.ip()).unwrap_or(0);
                        out.push(format!(
                            "atexit\t{function:08x}\t-\tsource=crt\tglobal=-\tname={name}\tsite={site:08x}\tinitializer={initializer}"
                        ));
                    }
                    rcx = None;
                    pushed.clear();
                }
                FlowControl::Return => break,
                _ if is_64 => {
                    if insn.op_count() > 0
                        && insn.op0_kind() == OpKind::Register
                        && insn.op0_register().full_register() == Register::RCX
                    {
                        rcx = match (insn.mnemonic(), insn.op1_kind()) {
                            (Mnemonic::Lea, OpKind::Memory) if insn.is_ip_rel_memory_operand() => {
                                Some(insn.ip_rel_memory_address())
                            }
                            (
                                Mnemonic::Mov,
                                OpKind::Immediate32 | OpKind::Immediate64 | OpKind::Immediate32to64,
                            ) => Some(insn.immediate(1)),
                            _ => None,
                        };
                    }
                }
                _ => match (insn.mnemonic(), insn.op0_kind()) {
                    (Mnemonic::Push, OpKind::Immediate32 | OpKind::Immediate8to32) => {
                        pushed.push(Some(u64::from(insn.immediate32())));
                    }
                    (Mnemonic::Push, _) => pushed.push(None),
                    (Mnemonic::Pop, _) => {
                        pushed.pop();
                    }
                    _ => {}
                },
            }
        }
    }
    notes.push(format!(
        "crt atexit: {} CRT initializer(s) read, {} registration(s) of a function the PDB names",
        seen.len(),
        out.len()
    ));
    (out, notes)
}

/// The POGO groups the image's debug directory names, for the extraction's
/// notes: K3's design leaves "are they there" unchecked on the witness.
pub(crate) fn pogo_note(image: &PeImage) -> String {
    let entries = rdex::pe_debug::read_pe_debug_directory(image).unwrap_or_default();
    let groups: Vec<String> = entries
        .into_iter()
        .filter_map(|e| match e.payload {
            rdex::pe_debug::DebugPayload::Pogo(groups) => Some(groups),
            _ => None,
        })
        .flatten()
        .map(|(_, _, name)| name)
        .filter(|n| n.starts_with(".CRT$"))
        .collect();
    if groups.is_empty() {
        "POGO: no entry, or no `.CRT$` group in it".to_string()
    } else {
        format!("POGO `.CRT$` groups: {}", groups.join(" "))
    }
}

// ── Task K3h: the field layout of every aggregate global ───────────────────

/// How deep the layouts are followed from a global: a member or base of an
/// aggregate type, or the element of an array of one, is one level. Far
/// above the witness (the note `layouts: … nested N deep at most` prints
/// the measure); an aggregate below it is not laid out, and the eval leaves
/// a claim there unjudged.
const MAX_LAYOUT_DEPTH: u32 = 16;
/// The most members (fields, bases, vfptrs) one aggregate is laid out with:
/// an aggregate with more is not laid out (a note says so).
const MAX_LAYOUT_MEMBERS: usize = 4096;
/// The units of work the layouts cost in all, charged before each: an
/// aggregate visited, a member read. A ceiling on a hostile PDB's type
/// graph, far above the witness's (the note prints the units spent).
const MAX_LAYOUT_WORK: u32 = 1 << 22;

/// What one member's type makes it: a scalar (`ptr` whether it is a
/// pointer), an aggregate, or an array of either, by its element.
struct MemberShape {
    /// The element's size in bytes (the whole member's when `count` is
    /// `None`).
    size: u64,
    ptr: bool,
    /// The element's aggregate (its full record), if it is one.
    aggregate: Option<pdb::TypeIndex>,
    /// The element count of an array, flattened over its dimensions.
    count: Option<u64>,
}

/// The layouts written so far, and the key each aggregate is written under.
pub(crate) struct Layouts {
    pub(crate) lines: Vec<String>,
    pub(crate) notes: Vec<String>,
    /// Full record index -> layout key.
    keys: BTreeMap<u32, String>,
    /// Layout key -> the full record it was given to.
    taken: BTreeMap<String, u32>,
    work: u32,
    capped: bool,
}

impl Layouts {
    fn new() -> Self {
        Layouts {
            lines: Vec::new(),
            notes: Vec::new(),
            keys: BTreeMap::new(),
            taken: BTreeMap::new(),
            work: 0,
            capped: false,
        }
    }

    /// Charge one unit of work; `false` once [`MAX_LAYOUT_WORK`] is spent.
    fn charge(&mut self) -> bool {
        match self.work.checked_add(1).filter(|w| *w <= MAX_LAYOUT_WORK) {
            Some(w) => {
                self.work = w;
                true
            }
            None => {
                if !self.capped {
                    self.capped = true;
                    self.notes.push(format!(
                        "layouts: MAX_LAYOUT_WORK ({MAX_LAYOUT_WORK}) spent; the aggregates not yet laid out have no layout record"
                    ));
                }
                false
            }
        }
    }

    /// The layout key of the aggregate whose full record is `full`: its
    /// class key, or, where another record already holds that key, the key
    /// with `#<n>` (the first `n` from 2 not taken), so two different
    /// aggregates never share a layout.
    fn key_of(&mut self, types: &Types<'_>, full: pdb::TypeIndex) -> String {
        if let Some(key) = self.keys.get(&full.0) {
            return key.clone();
        }
        let base = types
            .key_of(full)
            .unwrap_or_else(|| format!("<type {}>", full.0));
        let mut key = base.clone();
        let mut n: u32 = 2;
        while self.taken.get(&key).is_some_and(|i| *i != full.0) {
            key = format!("{base}#{n}");
            n = n.saturating_add(1);
        }
        self.taken.insert(key.clone(), full.0);
        self.keys.insert(full.0, key.clone());
        key
    }
}

/// The full record of the aggregate `index` names (a forward reference
/// resolved through its key), with its modifiers peeled; `None` for a type
/// that is not an aggregate.
fn full_aggregate(types: &Types<'_>, index: pdb::TypeIndex) -> Option<pdb::TypeIndex> {
    let mut at = index;
    for _ in 0..MAX_PEEL {
        let forward = match types.data(at)? {
            pdb::TypeData::Modifier(m) => {
                at = m.underlying_type;
                continue;
            }
            pdb::TypeData::Class(c) => c.properties.forward_reference(),
            pdb::TypeData::Union(u) => u.properties.forward_reference(),
            _ => return None,
        };
        return if forward {
            types.full.get(&types.key_of(at)?).copied()
        } else {
            Some(at)
        };
    }
    None
}

/// What a member of type `index` is ([`MemberShape`]).
fn member_shape(types: &Types<'_>, index: pdb::TypeIndex) -> MemberShape {
    let mut at = index;
    for _ in 0..MAX_PEEL {
        match types.data(at) {
            Some(pdb::TypeData::Modifier(m)) => at = m.underlying_type,
            _ => break,
        }
    }
    let element_of = |i: pdb::TypeIndex| -> (u64, bool, Option<pdb::TypeIndex>) {
        if let Some(full) = full_aggregate(types, i) {
            return (types.size(full, 0), false, Some(full));
        }
        let mut j = i;
        for _ in 0..MAX_PEEL {
            match types.data(j) {
                Some(pdb::TypeData::Modifier(m)) => j = m.underlying_type,
                Some(pdb::TypeData::Pointer(_)) => return (types.ptr, true, None),
                Some(pdb::TypeData::Primitive(p)) => {
                    return (types.size(j, 0), p.indirection.is_some(), None);
                }
                _ => break,
            }
        }
        (types.size(j, 0), false, None)
    };
    match types.data(at) {
        Some(pdb::TypeData::Array(a)) => {
            let total = u64::from(a.dimensions.last().copied().unwrap_or(0));
            let mut element = a.element_type;
            for _ in 0..MAX_PEEL {
                let inner = match types.data(element) {
                    Some(pdb::TypeData::Modifier(m)) => match types.data(m.underlying_type) {
                        Some(pdb::TypeData::Array(inner)) => inner,
                        _ => break,
                    },
                    Some(pdb::TypeData::Array(inner)) => inner,
                    _ => break,
                };
                element = inner.element_type;
            }
            let (size, ptr, aggregate) = element_of(element);
            MemberShape {
                size,
                ptr,
                aggregate,
                count: total.checked_div(size),
            }
        }
        _ => {
            let (size, ptr, aggregate) = element_of(at);
            MemberShape {
                size,
                ptr,
                aggregate,
                count: None,
            }
        }
    }
}

/// The `layout` and `member` records of every aggregate a data symbol's
/// type reaches (task K3h): the global's own type, or its array's element,
/// and below it every member, base and array element of an aggregate type,
/// to [`MAX_LAYOUT_DEPTH`]. One `layout` record per aggregate (its key, its
/// size, how many virtual bases it has, its name) and one `member` record
/// per vfptr, vbptr, non-virtual base and data member (its offset, role,
/// size, whether it is a pointer, the aggregate it is, and its element
/// count where it is an array: `size` is then the element's). A static
/// member, a method or a nested type declaration takes no storage in the
/// aggregate and has no record.
///
/// Returns the layouts and the layout key of each symbol's aggregate, by
/// the symbol's index in `symbols` (the types of the data symbols).
pub(crate) fn layouts(
    types: &Types<'_>,
    symbols: &[pdb::TypeIndex],
) -> (Layouts, BTreeMap<usize, String>) {
    let mut out = Layouts::new();
    let mut of_symbol = BTreeMap::new();
    let mut roots: Vec<(pdb::TypeIndex, u32)> = Vec::new();
    for (i, index) in symbols.iter().enumerate() {
        if let Some(full) = member_shape(types, *index).aggregate {
            of_symbol.insert(i, out.key_of(types, full));
            roots.push((full, 0));
        }
    }
    // Breadth-first from the roots in symbol order, so each aggregate is
    // laid out from its shallowest place. The records' order does not
    // matter (the truth's lines are sorted); the keys' does, and every key
    // is assigned in this fixed walk of the type graph.
    let mut stack: std::collections::VecDeque<(pdb::TypeIndex, u32)> = roots.into_iter().collect();
    let mut done: BTreeSet<u32> = BTreeSet::new();
    let mut deepest = 0u32;
    while let Some((full, depth)) = stack.pop_front() {
        if done.contains(&full.0) {
            continue;
        }
        if !out.charge() {
            break;
        }
        done.insert(full.0);
        deepest = deepest.max(depth);
        let key = out.key_of(types, full);
        let (size, name, fields) = match types.data(full) {
            Some(pdb::TypeData::Class(c)) => (
                c.size,
                c.name.to_string().into_owned(),
                types.fields(c.fields),
            ),
            Some(pdb::TypeData::Union(u)) => (
                u.size,
                u.name.to_string().into_owned(),
                types.fields(Some(u.fields)),
            ),
            _ => continue,
        };
        let mut members: Vec<String> = Vec::new();
        let mut nested: Vec<pdb::TypeIndex> = Vec::new();
        let mut vbases = 0u32;
        let mut over = false;
        let ptr = types.ptr;
        for field in &fields {
            if !out.charge() {
                over = true;
                break;
            }
            if members.len() >= MAX_LAYOUT_MEMBERS {
                out.notes.push(format!(
                    "layouts: `{key}` has more than MAX_LAYOUT_MEMBERS ({MAX_LAYOUT_MEMBERS}) members; not laid out"
                ));
                over = true;
                break;
            }
            match field {
                pdb::TypeData::VirtualFunctionTablePointer(_) => members.push(format!(
                    "member\t{key}\t0\trole=vfptr\tsize={ptr}\tptr=1\tclass=-\tcount=-\tname=-"
                )),
                pdb::TypeData::BaseClass(b) => {
                    let Some(base) = full_aggregate(types, b.base_class) else {
                        continue;
                    };
                    let base_key = out.key_of(types, base);
                    members.push(format!(
                        "member\t{key}\t{}\trole=base\tsize={}\tptr=0\tclass={base_key}\tcount=-\tname=-",
                        b.offset,
                        types.size(base, 0)
                    ));
                    nested.push(base);
                }
                pdb::TypeData::VirtualBaseClass(v) => {
                    vbases = vbases.saturating_add(1);
                    if v.direct {
                        members.push(format!(
                            "member\t{key}\t{}\trole=vbptr\tsize={ptr}\tptr=1\tclass=-\tcount=-\tname=-",
                            v.base_pointer_offset
                        ));
                    }
                }
                pdb::TypeData::Member(m) => {
                    let shape = member_shape(types, m.field_type);
                    let class = match shape.aggregate {
                        Some(a) => {
                            nested.push(a);
                            out.key_of(types, a)
                        }
                        None => "-".to_string(),
                    };
                    members.push(format!(
                        "member\t{key}\t{}\trole=field\tsize={}\tptr={}\tclass={class}\tcount={}\tname={}",
                        m.offset,
                        shape.size,
                        u8::from(shape.ptr),
                        shape
                            .count
                            .map_or_else(|| "-".to_string(), |c| c.to_string()),
                        m.name
                    ));
                }
                _ => {}
            }
        }
        if over {
            continue;
        }
        out.lines.push(format!(
            "layout\t{key}\tsize={size}\tvbases={vbases}\tname={name}"
        ));
        out.lines.extend(members);
        match depth.checked_add(1).filter(|d| *d <= MAX_LAYOUT_DEPTH) {
            Some(next) => stack.extend(nested.into_iter().map(|n| (n, next))),
            None if !nested.is_empty() => out.notes.push(format!(
                "layouts: `{key}` is MAX_LAYOUT_DEPTH ({MAX_LAYOUT_DEPTH}) deep; its {} nested aggregate(s) are not laid out from it",
                nested.len()
            )),
            None => {}
        }
    }
    let written = out
        .lines
        .iter()
        .filter(|l| l.starts_with("layout\t"))
        .count();
    out.notes.push(format!(
        "layouts: {written} aggregate(s) laid out, {} member record(s), nested {deepest} deep at most, {} unit(s) of work",
        out.lines.len() - written,
        out.work
    ));
    (out, of_symbol)
}
