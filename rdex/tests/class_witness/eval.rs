//! The class-recovery truth format and its metrics (task CLASS-EVAL, plan
//! P0), shared by `examples/class_eval.rs` (which writes truth from PDBs and
//! measures the corpora) and `tests/class_witness_replay.rs` (which replays
//! the committed witness in the gate). Nothing here reads a PDB: the truth is
//! text, so the gate needs neither a compiler nor a PDB.
//!
//! # The truth file
//!
//! One record per line, fields separated by tabs, `key=value` after the
//! positional ones; `#` starts a comment. Addresses are RVAs in hex. The
//! lines are sorted, so a truth file diffs line by line.
//!
//! | record | positional | named |
//! |---|---|---|
//! | `binary` | name | `machine`, `ptr` |
//! | `class` | key | `name`, `size` |
//! | `base` | derived key, base key | `virtual`, `offset` (non-virtual) or `vbptr`, `vbindex` (virtual) |
//! | `vmethod` | class key, method | `slot` (`?` unresolved), `intro`, `pure`, `proto` |
//! | `field` | class key, member | `offset`, `width`, `type` |
//! | `vtable` | rva, `??_7` symbol | `class`, `rtti`, `slots` |
//! | `slot` | vtable rva, index, target rva | `target` (its PDB name) |
//! | `site` | id | `call` (rva, `-` when devirtualised), `slot` (the vftable index the call reads, `-` unknown), `targets`, `names` |
//!
//!
//! The data truth (task K3a, plan K3), written by
//! `examples/class_eval_parts/data_truth.rs`:
//!
//! | record | positional | named |
//! |---|---|---|
//! | `gdata` | rva, name | `scope` (`global`, `local`, `tls`), `section`, `size`, `kind`, `class`, `count`, `width`, `own`, `layout` (task K3h: the layout key of its aggregate type or element, `-` for none), `type` |
//! | `layout` | layout key | `size`, `vbases` (how many virtual bases, direct or not), `name` |
//! | `member` | layout key, offset | `role` (`field`, `base`, `vfptr`, `vbptr`), `size` (an array's element's), `ptr` (`1` a pointer type), `class` (the layout key of its aggregate type or element, `-`), `count` (an array's element count, `-`), `name` |
//! | `pubdata` | rva, public name | `section`, `kind`, `own` |
//! | `crt` | table letter (`c`, `i`, `p`, `t`, `l`, `d`) | `a`, `z` (the brackets' RVAs), `slots`, `section` |
//! | `crtentry` | table letter, slot rva | `target` (rva, `-` for a null slot), `name` |
//! | `tls` | callback rva | `slot`, `name` |
//! | `init` | initializer rva, global rva (`-` unresolved) | `global`, `name` |
//! | `atexit` | registered function rva, global rva (`-`) | `source` (`destructor`, `explicit`), `global`, `name` |
//! | `string` | rva, `??_C@` name | `encoding` (`narrow`, `wide`), `bytes` |
//! | `imp` | rva, `__imp_` name | |
//!
//! A `gdata` or `pubdata` `kind` is the K3 facade's item kind as the truth
//! sees it: `vtable`, `rtti`, `global`, `global-class`,
//! `global-class-array`, `pointer-table`, `pointer`, `structure`,
//! `crt-bracket` (a table's bracket) and `crt-entry` (a datum between a
//! table's brackets), both judged as part of their table, or
//! `public` (a data public nothing else classifies). `width` is the size of
//! the base type (the element's for an array); `own` says whether the
//! witness's own object file contributed the bytes.
//!
//! The `layout` and `member` records (task K3h) lay out every aggregate a
//! data symbol's type reaches, from the PDB's member lists: the global's
//! class or struct (or its array's element), and below it each member,
//! base and array element of an aggregate type, CRT structures included.
//! A claim inside an aggregate global is judged against them
//! ([`placement`]); the `class`/`field` records stay the class metrics'
//! (they describe the classes with a vftable only).
//!
//! The `string` metric's scope (task K3f): a literal counts toward recall
//! only when the image references it — an instruction names its RVA or a
//! relocated word points at it, computed here from the binary
//! ([`image_references`]), not hand-listed. The rest are counted in
//! [`STRING_OUTSIDE_SCOPE`]: the data map omits an unreferenced string
//! (VectRE sign-off item 3).
//!
//! A site's `targets` are groups separated by `,`, one per target function,
//! each the function's RVA and its thunks' separated by `/`: a slot may hold
//! any of them. The site is contained when every group has a member in the
//! candidate set, exact when it is contained and every candidate is in a
//! group.
//!
//! A class key is the class's mangled qualified name as RTTI and the `??_7`
//! symbols spell it (`Rect@cw@@`, `?$Box@H@cw@@`): the PDB's unique name
//! without `.?AV`/`.?AU`, the `??_7` name between `??_7` and `6B`, and RTTI's
//! raw name without `.?AV`/`.?AU`. One spelling for all three, so no
//! demangler sits between the truth and the answer. The `classes` metric is
//! the exception: an exported member names its class only through the
//! demangler, so that metric compares display names (`name=`), keywords and
//! blanks squeezed out.
//!
//! # Static types from outside (the P4 boundary)
//!
//! VectRE owns the dataflow that finds a call site's static type; rdex
//! answers the slot query (plan, "Targets and the boundary with VectRE").
//! [`SiteTypes`] is that input as a file — `program,site,class key` per line
//! — and [`score`] answers each typed site from today's facts: the slot of
//! every vftable bound to the static class or to a class RTTI says derives
//! from it. `tests/class_witness/site_types.csv` is the witness's own, read
//! off the source (the parameter type of each site function): the static
//! types a perfect dataflow would hand over.
//!
//! # The query itself (task P4)
//!
//! [`score_resolve`] scores rdex's `VirtualCallIndex::resolve` — the query the
//! P4 facade signed off — rather than [`slot_query`]'s set arithmetic, in
//! the facade's input modes ([`TypeMode`]): rdex's own static types (none
//! exist yet: the row says so), VectRE's `site_types.csv` (a file handed
//! in; `site_types.vectre-fixture.csv` is the fixture that exercises the
//! mode until VectRE writes one — it may name a union, `A|B`), the truth's
//! own types (this directory's `site_types.csv`, the upper bound, pinned by
//! the replay), and no type at all (the floor).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use rdex::data_map::{
    CrtTableKind, DataMap, DataMapInputs, DataMapOptions, GlobalType, HeaderGlobal, ItemKind,
    StringEncoding, Width, data_map,
};
use rdex::demangle::msvc_signature::MsvcSymbol;
use rdex::function_map::{FunctionMap, NameSource};
use rdex::parsed_image::ParsedImage;
use rdex::pe_exports::read_pe_exports;
use rdex::pe_image::PeImage;
use rdex::pointer_tables::{TableShape, pointer_tables};
use rdex::rtti::{self, BaseOffset, TypeInfo};
use rdex::virtual_calls::{
    ClassKey, Receiver, SlotCode, SlotRef, VirtualCallIndex, VirtualCallQuery,
};

/// The longest run of code pointers read at an exported vftable.
const MAX_EXPORT_SLOTS: u32 = 512;

/// The class key of an RTTI or PDB unique name (`.?AVRect@cw@@` ->
/// `Rect@cw@@`); a name without the prefix is its own key.
pub fn class_key_of_unique(unique: &str) -> String {
    for prefix in [".?AV", ".?AU", ".?AT", ".?AW4"] {
        if let Some(rest) = unique.strip_prefix(prefix) {
            return rest.to_string();
        }
    }
    unique.to_string()
}

/// The class key of a `??_7` symbol (`??_7Rect@cw@@6B@` -> `Rect@cw@@`,
/// `??_7Stream@cw@@6BWritable@1@@` -> `Stream@cw@@`).
pub fn class_key_of_vftable(symbol: &str) -> Option<String> {
    let rest = symbol.strip_prefix("??_7")?;
    if let Some(end) = rest.find("@@6B") {
        return Some(rest[..end + 2].to_string());
    }
    // A class local to a function: its qualified name ends in the
    // function's encoding and one `@` (`X@?1??f@@YAXXZ@6B@`).
    let end = rest.find("@6B")?;
    Some(rest[..end + 1].to_string())
}

/// A class's display name with the keywords and blanks taken out, so the
/// PDB's `cw::Box<int>`, RTTI's and the demangler's spellings compare.
pub fn squeeze(name: &str) -> String {
    let mut s = name.to_string();
    for keyword in ["class ", "struct ", "union ", "enum "] {
        s = s.replace(keyword, "");
    }
    s.chars().filter(|c| !c.is_whitespace()).collect()
}

/// One `vtable` record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TruthVTable {
    pub rva: u32,
    pub symbol: String,
    pub class: String,
    pub rtti: bool,
    pub slots: u32,
}

/// One `site` record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TruthSite {
    pub id: String,
    pub call: Option<u32>,
    pub slot: Option<u32>,
    /// One set per target function: its RVA and its thunks'.
    pub targets: Vec<BTreeSet<u32>>,
}

impl TruthSite {
    /// Every group has a member in `set`.
    pub fn contained_in(&self, set: &BTreeSet<u32>) -> bool {
        self.targets.iter().all(|g| !g.is_disjoint(set))
    }

    /// Contained, and every candidate is in some group.
    pub fn exactly(&self, set: &BTreeSet<u32>) -> bool {
        self.contained_in(set)
            && set
                .iter()
                .all(|c| self.targets.iter().any(|g| g.contains(c)))
    }
}

/// A truth file, read back.
#[derive(Debug, Default, Clone)]
pub struct Truth {
    pub binary: String,
    pub machine: String,
    /// Class key -> (display name, size).
    pub classes: BTreeMap<String, (String, u64)>,
    /// (derived, base, virtual) -> the non-virtual offset.
    pub bases: BTreeMap<(String, String, bool), Option<i64>>,
    /// (class, method, slot, proto).
    pub vmethods: Vec<(String, String, Option<u32>, String)>,
    /// (class, offset, width).
    pub fields: BTreeSet<(String, u64, u64)>,
    /// (class, offset) of each field whose type is a pointer (its type text
    /// holds a `*`; task K3e-R1): where a pointer claim inside a class
    /// global is consistent with the PDB's type.
    pub pointer_fields: BTreeSet<(String, u64)>,
    pub vtables: Vec<TruthVTable>,
    /// (vtable rva, index, target rva).
    pub slots: BTreeSet<(u32, u32, u32)>,
    pub sites: Vec<TruthSite>,
    /// (derived, virtual base) -> (vbptr offset, index in the vbtable), the
    /// PDB's `LF_VBCLASS` of a direct virtual base.
    pub vbases: BTreeMap<(String, String), (i64, i64)>,
    /// Class -> its `LF_VTSHAPE` count, for each class whose field list
    /// introduces a vfptr (`LF_VFUNCTAB`).
    pub vfptrs: BTreeMap<String, Option<u32>>,
    /// (class, the class whose vfptr the slot counts in, slot) of every
    /// virtual method with a prototype: one entry per slot, so a slot a
    /// destructor and its `__vecDelDtor` share counts once.
    pub slot_protos: BTreeSet<(String, String, u32)>,
    /// Squeezed display names of the classes with code in the image and no
    /// vftable (`npclass`): real classes no vftable-based reader can see.
    pub npclasses: BTreeSet<String>,
    /// The data truth (task K3a); empty in a truth written before it.
    pub data: DataTruth,
}

/// One `gdata` record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TruthDatum {
    pub rva: u32,
    pub name: String,
    pub kind: String,
    pub size: u64,
    pub class: Option<String>,
    pub width: Option<u64>,
    pub own: Option<bool>,
    /// The element count of an array (`count=`), `None` for a scalar.
    pub count: Option<u64>,
    /// The PDB's type text (`type=`), empty where the record has none.
    pub ty: String,
    /// The layout key of the global's aggregate type, or of its array's
    /// element (`layout=`, task K3h): a key of [`DataTruth::layouts`].
    /// `None` for a scalar, and in a truth written before K3h.
    pub layout: Option<String>,
}

/// One member of an aggregate's layout (a `member` record, task K3h).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LayoutMember {
    /// The offset in the aggregate.
    pub offset: u64,
    /// `field`, `base` (a non-virtual base), `vfptr` or `vbptr`.
    pub role: String,
    /// The size in bytes: the element's for an array.
    pub size: u64,
    /// Whether the member (an array's element) is of a pointer type.
    pub ptr: bool,
    /// The layout key of the member's (an array's element's) aggregate.
    pub class: Option<String>,
    /// The element count of an array member.
    pub count: Option<u64>,
}

/// An aggregate's layout (a `layout` record and its `member` records, task
/// K3h).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TruthLayout {
    pub size: u64,
    /// How many virtual bases the aggregate has, direct or not: their
    /// place is not fixed in the type, so no member places them.
    pub vbases: u32,
    pub members: Vec<LayoutMember>,
}

impl TruthDatum {
    /// The string encoding of a character array (task K3h): `narrow` for
    /// an array of `char`, `wide` for an array of `wchar_t`, by the
    /// element's type text with its qualifiers taken off and its element
    /// width; `None` for anything else (`unsigned char`, `char16_t`, a
    /// scalar).
    pub fn text_encoding(&self) -> Option<&'static str> {
        self.count?;
        let element = self.ty.split('[').next()?;
        let bare: Vec<&str> = element
            .split_whitespace()
            .filter(|w| !matches!(*w, "const" | "volatile"))
            .collect();
        match (bare.as_slice(), self.width) {
            (["char"], Some(1)) => Some("narrow"),
            (["wchar_t"], Some(2)) => Some("wide"),
            _ => None,
        }
    }
}

/// The data records of a truth file (task K3a).
#[derive(Debug, Default, Clone)]
pub struct DataTruth {
    /// Whether the file carries any data record: a truth written before
    /// K3a has none, and is not scored on data.
    pub present: bool,
    pub gdata: Vec<TruthDatum>,
    /// (rva, name, kind).
    pub pubdata: Vec<(u32, String, String)>,
    /// Table letter -> (`__x?_a`, `__x?_z`).
    pub crt: BTreeMap<char, (u32, u32)>,
    /// (table letter, slot rva, target rva).
    pub crt_entries: Vec<(char, u32, Option<u32>)>,
    pub tls: BTreeSet<u32>,
    /// (initializer rva, global rva).
    pub inits: Vec<(u32, Option<u32>)>,
    /// (registered function rva, global rva, source): `destructor` (a
    /// `` `dynamic atexit destructor' ``), `explicit` (a `// @atexit` line of
    /// the witness) or `crt` (the CRT's own initializers' registrations, read
    /// from the PDB and the call site; task K3e-R1).
    pub atexits: Vec<(u32, Option<u32>, String)>,
    pub strings: BTreeSet<u32>,
    /// A literal's byte count (`bytes=`, its terminator included), where
    /// the mangled name states it: the bytes the record covers.
    pub string_bytes: BTreeMap<u32, u64>,
    /// A literal's encoding (`encoding=`: `narrow` or `wide`), where the
    /// record states it (task K3h: a tail-merged suffix is judged by it).
    pub string_encodings: BTreeMap<u32, String>,
    pub imports: BTreeSet<u32>,
    /// Layout key -> the aggregate's layout (task K3h): every aggregate a
    /// data symbol's type reaches, CRT structures included.
    pub layouts: BTreeMap<String, TruthLayout>,
}

/// The item kinds the data metric scores, in the order it prints them.
pub const DATA_KINDS: &[&str] = &[
    "vtable",
    "rtti",
    "string",
    "import-slot",
    "crt-table",
    "tls-callbacks",
    "pointer-table",
    "pointer",
    "global",
    "global-class",
    "global-class-array",
    "structure",
];

/// The proof tiers the data metric scores separately (`rdex::evidence::Tier`
/// without `Observed`, which needs a dump).
pub const DATA_TIERS: &[&str] = &["proven", "inferred", "candidate"];

/// The figures the data metric prints beside the item kinds.
pub const DATA_FIGURES: &[&str] = &[
    "data-class-exact",
    "data-class-atleast",
    "data-s1-class",
    "data-width",
    "data-width-child",
    "crt-bounds",
    "tls-bounds",
    "atexit-entries",
];

/// The rows of one item kind, by level (task K3e, the controller's nesting
/// ruling): `data-<kind>` the top-level items, judged by their start against
/// the truth's items of the kind; `data-<kind>-child` the children, each
/// right where the truth has an item of the kind at its start or where it
/// lies inside a truth item (at a field's offset, where the PDB gives the
/// field layout) — precision only; `data-<kind>-recall` the truth's items of
/// the kind found at any level by their start — recall only.
pub const DATA_LEVELS: &[&str] = &["", "-child", "-recall"];

/// Every data metric's name, in the order the report prints them.
pub fn data_metric_names() -> Vec<String> {
    DATA_KINDS
        .iter()
        .flat_map(|k| DATA_LEVELS.iter().map(move |l| format!("data-{k}{l}")))
        .chain(DATA_FIGURES.iter().map(|f| (*f).to_string()))
        .collect()
}

impl DataTruth {
    /// The truth's items: start RVAs per item kind. A table's brackets are
    /// its table, a `public` nothing classifies is no kind's.
    pub fn items(&self, vtables: &[TruthVTable]) -> BTreeMap<&'static str, BTreeSet<u32>> {
        let mut out: BTreeMap<&'static str, BTreeSet<u32>> = BTreeMap::new();
        let kind = |k: &str| DATA_KINDS.iter().copied().find(|d| *d == k);
        for v in vtables {
            out.entry("vtable").or_default().insert(v.rva);
        }
        for d in &self.gdata {
            if let Some(k) = kind(&d.kind) {
                out.entry(k).or_default().insert(d.rva);
            }
        }
        let named: BTreeSet<u32> = self.gdata.iter().map(|d| d.rva).collect();
        for (rva, _, k) in &self.pubdata {
            if let Some(k) = kind(k)
                && !named.contains(rva)
            {
                out.entry(k).or_default().insert(*rva);
            }
        }
        for (group, (a, _)) in &self.crt {
            let k = if *group == 'l' {
                "tls-callbacks"
            } else {
                "crt-table"
            };
            out.entry(k).or_default().insert(*a);
        }
        if !self.strings.is_empty() {
            out.insert("string", self.strings.clone());
        }
        if !self.imports.is_empty() {
            out.insert("import-slot", self.imports.clone());
        }
        out
    }
}

fn named<'a>(fields: &'a [&'a str], key: &str) -> Option<&'a str> {
    fields
        .iter()
        .find_map(|f| f.strip_prefix(key).and_then(|rest| rest.strip_prefix('=')))
}

fn hex(text: &str) -> Result<u32, String> {
    u32::from_str_radix(text.trim_start_matches("0x"), 16).map_err(|e| format!("{text}: {e}"))
}

/// An RVA field that may be `-`.
fn opt_hex(text: &str) -> Result<Option<u32>, String> {
    if text == "-" {
        Ok(None)
    } else {
        hex(text).map(Some)
    }
}

/// The table letter of a `crt`, `crtentry` record.
fn letter(text: &str) -> Result<char, String> {
    let mut chars = text.chars();
    match (chars.next(), chars.next()) {
        (Some(c), None) if c.is_ascii_lowercase() => Ok(c),
        _ => Err(format!("not a table letter: {text}")),
    }
}

/// One data record (task K3a) into `data`.
fn parse_data(data: &mut DataTruth, fields: &[&str]) -> Result<(), String> {
    let at = |i: usize| {
        fields
            .get(i)
            .copied()
            .ok_or_else(|| format!("field {i} missing"))
    };
    let need = |key: &str| named(fields, key).ok_or_else(|| format!("no `{key}`"));
    data.present = true;
    match fields[0] {
        "gdata" => data.gdata.push(TruthDatum {
            rva: hex(at(1)?)?,
            name: at(2)?.to_string(),
            kind: need("kind")?.to_string(),
            size: need("size")?.parse().map_err(|_| "size".to_string())?,
            class: named(fields, "class")
                .filter(|c| *c != "-")
                .map(str::to_string),
            width: named(fields, "width").and_then(|w| w.parse().ok()),
            own: match named(fields, "own") {
                Some("1") => Some(true),
                Some("0") => Some(false),
                _ => None,
            },
            count: named(fields, "count").and_then(|c| c.parse().ok()),
            ty: named(fields, "type").unwrap_or("").to_string(),
            layout: named(fields, "layout")
                .filter(|l| *l != "-")
                .map(str::to_string),
        }),
        "layout" => {
            let key = at(1)?.to_string();
            let layout = data.layouts.entry(key).or_default();
            layout.size = need("size")?.parse().map_err(|_| "size".to_string())?;
            layout.vbases = need("vbases")?.parse().map_err(|_| "vbases".to_string())?;
        }
        "member" => {
            let key = at(1)?.to_string();
            let offset = at(2)?.parse().map_err(|_| "offset".to_string())?;
            let member = LayoutMember {
                offset,
                role: need("role")?.to_string(),
                size: need("size")?.parse().map_err(|_| "size".to_string())?,
                ptr: need("ptr")? == "1",
                class: named(fields, "class")
                    .filter(|c| *c != "-")
                    .map(str::to_string),
                count: named(fields, "count").and_then(|c| c.parse().ok()),
            };
            data.layouts.entry(key).or_default().members.push(member);
        }
        "pubdata" => {
            data.pubdata
                .push((hex(at(1)?)?, at(2)?.to_string(), need("kind")?.to_string()))
        }
        "crt" => {
            data.crt
                .insert(letter(at(1)?)?, (hex(need("a")?)?, hex(need("z")?)?));
        }
        "crtentry" => {
            data.crt_entries
                .push((letter(at(1)?)?, hex(at(2)?)?, opt_hex(need("target")?)?))
        }
        "tls" => {
            data.tls.insert(hex(at(1)?)?);
        }
        "init" => data.inits.push((hex(at(1)?)?, opt_hex(at(2)?)?)),
        "atexit" => {
            data.atexits
                .push((hex(at(1)?)?, opt_hex(at(2)?)?, need("source")?.to_string()))
        }
        "string" => {
            let rva = hex(at(1)?)?;
            data.strings.insert(rva);
            if let Some(bytes) = named(fields, "bytes").and_then(|b| b.parse().ok()) {
                data.string_bytes.insert(rva, bytes);
            }
            if let Some(encoding) = named(fields, "encoding") {
                data.string_encodings.insert(rva, encoding.to_string());
            }
        }
        "imp" => {
            data.imports.insert(hex(at(1)?)?);
        }
        other => return Err(format!("not a data record: {other}")),
    }
    Ok(())
}

impl Truth {
    /// Read a truth file.
    pub fn parse(text: &str) -> Result<Truth, String> {
        let mut truth = Truth::default();
        for (n, line) in text.lines().enumerate() {
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let fields: Vec<&str> = line.split('\t').collect();
            let at = |i: usize| {
                fields
                    .get(i)
                    .copied()
                    .ok_or_else(|| format!("line {}: field {i} missing: {line}", n + 1))
            };
            let bad = |what: &str| format!("line {}: {what}: {line}", n + 1);
            match fields[0] {
                "binary" => {
                    truth.binary = at(1)?.to_string();
                    truth.machine = named(&fields, "machine").unwrap_or("").to_string();
                }
                "class" => {
                    let size = named(&fields, "size")
                        .and_then(|s| s.parse().ok())
                        .ok_or_else(|| bad("class without size"))?;
                    let name = named(&fields, "name").unwrap_or("").to_string();
                    truth.classes.insert(at(1)?.to_string(), (name, size));
                }
                "base" => {
                    let virtual_ = named(&fields, "virtual") == Some("1");
                    let offset = named(&fields, "offset").and_then(|o| o.parse().ok());
                    truth
                        .bases
                        .insert((at(1)?.to_string(), at(2)?.to_string(), virtual_), offset);
                    let vbptr = named(&fields, "vbptr").and_then(|o| o.parse().ok());
                    let vbindex = named(&fields, "vbindex").and_then(|o| o.parse().ok());
                    if let (true, Some(p), Some(i)) = (virtual_, vbptr, vbindex) {
                        truth
                            .vbases
                            .insert((at(1)?.to_string(), at(2)?.to_string()), (p, i));
                    }
                }
                "vmethod" => {
                    let slot = named(&fields, "slot").and_then(|s| s.parse().ok());
                    let proto = named(&fields, "proto").unwrap_or("").to_string();
                    if let (Some(slot), Some(host)) = (slot, named(&fields, "vfptr"))
                        && !proto.is_empty()
                    {
                        truth
                            .slot_protos
                            .insert((at(1)?.to_string(), host.to_string(), slot));
                    }
                    truth
                        .vmethods
                        .push((at(1)?.to_string(), at(2)?.to_string(), slot, proto));
                }
                "field" => {
                    let offset = named(&fields, "offset").and_then(|s| s.parse().ok());
                    let width = named(&fields, "width").and_then(|s| s.parse().ok());
                    let (Some(offset), Some(width)) = (offset, width) else {
                        return Err(bad("field without offset or width"));
                    };
                    if named(&fields, "type").is_some_and(|t| t.contains('*')) {
                        truth.pointer_fields.insert((at(1)?.to_string(), offset));
                    }
                    truth.fields.insert((at(1)?.to_string(), offset, width));
                }
                "vtable" => truth.vtables.push(TruthVTable {
                    rva: hex(at(1)?)?,
                    symbol: at(2)?.to_string(),
                    class: named(&fields, "class")
                        .ok_or_else(|| bad("vtable without class"))?
                        .to_string(),
                    rtti: named(&fields, "rtti") == Some("1"),
                    slots: named(&fields, "slots")
                        .and_then(|s| s.parse().ok())
                        .ok_or_else(|| bad("vtable without slots"))?,
                }),
                "slot" => {
                    truth.slots.insert((
                        hex(at(1)?)?,
                        at(2)?.parse().map_err(|_| bad("index"))?,
                        hex(at(3)?)?,
                    ));
                }
                "site" => {
                    let call = match named(&fields, "call") {
                        Some("-") | None => None,
                        Some(rva) => Some(hex(rva)?),
                    };
                    let slot = named(&fields, "slot").and_then(|s| s.parse().ok());
                    let targets = named(&fields, "targets")
                        .unwrap_or("")
                        .split(',')
                        .filter(|g| !g.is_empty())
                        .map(|g| g.split('/').map(hex).collect::<Result<BTreeSet<u32>, _>>())
                        .collect::<Result<_, _>>()?;
                    truth.sites.push(TruthSite {
                        id: at(1)?.to_string(),
                        call,
                        slot,
                        targets,
                    });
                }
                "vfptr" => {
                    let shape = named(&fields, "shape").and_then(|s| s.parse().ok());
                    truth.vfptrs.insert(at(1)?.to_string(), shape);
                }
                "npclass" => {
                    truth.npclasses.insert(at(1)?.to_string());
                }
                "gdata" | "pubdata" | "crt" | "crtentry" | "tls" | "init" | "atexit" | "string"
                | "imp" | "layout" | "member" => {
                    parse_data(&mut truth.data, &fields).map_err(|e| bad(&e))?;
                }
                other => return Err(bad(&format!("unknown record `{other}`"))),
            }
        }
        Ok(truth)
    }

    /// The classes with at least one `??_7` vftable in the image: the
    /// universe the per-class metrics are over (a class with no vftable
    /// emitted is invisible to every vtable-based method, RTTI included).
    pub fn vtable_classes(&self) -> BTreeSet<&str> {
        self.vtables.iter().map(|v| v.class.as_str()).collect()
    }

    /// The program a witness truth belongs to: its label up to the first
    /// `-` (`witness-x86-nogr-o2` -> `witness`).
    pub fn program(&self) -> &str {
        self.binary.split('-').next().unwrap_or("")
    }
}

/// The static type of each call site, supplied from outside:
/// `program,site,class key` per line, `#` a comment.
#[derive(Debug, Default, Clone)]
pub struct SiteTypes(pub BTreeMap<(String, String), String>);

impl SiteTypes {
    pub fn parse(text: &str) -> Result<SiteTypes, String> {
        let mut out = BTreeMap::new();
        for line in text.lines().map(str::trim) {
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let fields: Vec<&str> = line.split(',').map(str::trim).collect();
            let [program, site, class] = fields[..] else {
                return Err(format!("not `program,site,class key`: {line}"));
            };
            out.insert((program.to_string(), site.to_string()), class.to_string());
        }
        Ok(SiteTypes(out))
    }

    fn of(&self, program: &str, site: &str) -> Option<&str> {
        self.0
            .get(&(program.to_string(), site.to_string()))
            .map(String::as_str)
    }

    /// The site's static types: one class key, or several separated by
    /// `|` (a union from dataflow, `Receiver::OneOf`).
    pub fn keys_of(&self, program: &str, site: &str) -> Vec<&str> {
        self.of(program, site)
            .map(|k| {
                k.split('|')
                    .map(str::trim)
                    .filter(|k| !k.is_empty())
                    .collect()
            })
            .unwrap_or_default()
    }
}

/// Which of rdex's readers made a claim.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Source {
    /// `rtti::recover_types` with no symbols.
    Rtti,
    /// The export table's names: `??_7…` data for the vftables (the
    /// function map's exported data), every exported member's class through
    /// `demangle::msvc_structured` for the classes.
    Export,
    /// `pointer_tables`' `ComVTable` runs.
    Com,
    /// `TypeInfo::rttiless` (task P2): the vtables `recover_types` finds
    /// without RTTI, from `??_7` exports and the heads the code stores.
    Rttiless,
}

impl Source {
    pub fn name(self) -> &'static str {
        match self {
            Source::Rtti => "rtti",
            Source::Export => "export",
            Source::Com => "com",
            Source::Rttiless => "rttiless",
        }
    }
}

/// What today's rdex says about one image, in the truth's terms. Built from
/// the image alone: no PDB, no symbols.
#[derive(Debug, Default, Clone)]
pub struct Answers {
    pub vtables: BTreeMap<Source, BTreeSet<u32>>,
    pub bindings: BTreeMap<Source, BTreeSet<(u32, String)>>,
    /// Squeezed display names of the classes each source names.
    pub classes: BTreeMap<Source, BTreeSet<String>>,
    /// (derived, base, virtual) -> the offset when `Fixed`.
    pub edges: BTreeMap<(String, String, bool), Option<i64>>,
    /// (derived, virtual base, vbptr offset, index in the vbtable): the
    /// `PMD` of each virtual base RTTI states (`vdisp` / 4).
    pub vbase_pmd: BTreeSet<(String, String, i64, i64)>,
    /// (vtable rva, index, target rva), from RTTI.
    pub slots: BTreeSet<(u32, u32, u32)>,
    /// The words of each exported vftable, read while they are code
    /// addresses of the image: what a slot query on an exported vftable
    /// reads today.
    pub export_slots: BTreeMap<u32, Vec<u32>>,
    /// (vtable rva, index, target rva), from `TypeInfo::rttiless`.
    pub rttiless_slots: BTreeSet<(u32, u32, u32)>,
    /// (vtable rva, squeezed display name) of every class `TypeInfo::rttiless`
    /// binds a vtable to; `score` spells it as the truth's key.
    pub rttiless_named: BTreeSet<(u32, String)>,
    /// (vtable rva, `this` offset): per storing function and offset, the
    /// last vptr write — the offset a constructor leaves the vtable at.
    pub subobject_offsets: BTreeSet<(u32, i64)>,
    /// Refusals and errors, by reader, so a zero is never silent.
    pub notes: Vec<String>,
    /// The virtual-call index over the image's RTTI with its code (task
    /// P4): what [`score_resolve`] asks.
    pub index: Option<VirtualCallIndex>,
    /// The image base the index's addresses are relative to.
    pub image_base: u64,
    /// The data map's claims (task K3a): empty until K3b builds the map.
    pub data: DataAnswers,
}

/// Run today's readers over `image`.
pub fn answers(image: &PeImage) -> Answers {
    let mut out = Answers::default();
    let base = image.base();
    let rva = |va: u64| u32::try_from(va.wrapping_sub(base)).ok();
    let types: Option<TypeInfo> = match rtti::recover_types(image, None) {
        Ok(t) => Some(t),
        Err(e) => {
            out.notes.push(format!("recover_types: {e}"));
            None
        }
    };
    if let Some(types) = &types {
        let found = out.vtables.entry(Source::Rtti).or_default();
        let mut bound = BTreeSet::new();
        let mut named = BTreeSet::new();
        for vtable in &types.vtables {
            let Some(at) = rva(vtable.va) else { continue };
            found.insert(at);
            if let Some(class) = vtable.class.and_then(|c| types.try_class(c)) {
                bound.insert((at, class_key_of_unique(&class.raw_name)));
                named.insert(squeeze(&class.name));
            }
            for (i, slot) in vtable.slots.iter().enumerate() {
                if let Some(target) = rva(slot.va) {
                    out.slots
                        .insert((at, u32::try_from(i).unwrap_or(u32::MAX), target));
                }
            }
        }
        out.bindings.insert(Source::Rtti, bound);
        out.classes.insert(Source::Rtti, named);
        // Vtables without RTTI (task P2).
        let found = out.vtables.entry(Source::Rttiless).or_default();
        let mut last: BTreeMap<(u64, i64), (u64, u32)> = BTreeMap::new();
        for vtable in &types.rttiless {
            let Some(at) = rva(vtable.va) else { continue };
            found.insert(at);
            for class in &vtable.classes {
                out.rttiless_named.insert((at, squeeze(class)));
            }
            for (i, slot) in vtable.slots.iter().enumerate() {
                if let Some(target) = rva(slot.va) {
                    out.rttiless_slots
                        .insert((at, u32::try_from(i).unwrap_or(u32::MAX), target));
                }
            }
            for write in &vtable.writes {
                if let (Some(function), Some(offset)) = (write.function, write.this_offset) {
                    let entry = last.entry((function, offset)).or_insert((write.at, at));
                    if write.at >= entry.0 {
                        *entry = (write.at, at);
                    }
                }
            }
        }
        for ((_, offset), (_, at)) in last {
            out.subobject_offsets.insert((at, offset));
        }
        for class in &types.classes {
            let derived = class_key_of_unique(&class.raw_name);
            for b in &class.bases {
                let Some(base_class) = types.try_class(b.base) else {
                    continue;
                };
                let offset = match b.offset {
                    BaseOffset::Fixed { 0: o, .. } if !b.is_virtual => Some(o),
                    _ => None,
                };
                if let BaseOffset::ThroughVbtable {
                    vbtable_offset_in_object,
                    index_in_vbtable,
                    ..
                } = b.offset
                    && b.is_virtual
                {
                    out.vbase_pmd.insert((
                        derived.clone(),
                        class_key_of_unique(&base_class.raw_name),
                        i64::from(vbtable_offset_in_object),
                        i64::from(index_in_vbtable) / 4,
                    ));
                }
                out.edges.insert(
                    (
                        derived.clone(),
                        class_key_of_unique(&base_class.raw_name),
                        b.is_virtual,
                    ),
                    offset,
                );
            }
        }
    }
    let map = FunctionMap::of(image, types.as_ref());
    let found = out.vtables.entry(Source::Export).or_default();
    let mut bound = BTreeSet::new();
    let ptr: u32 = if image.is_64_bit() { 8 } else { 4 };
    for data in map.data() {
        if data.source == NameSource::ExportTable
            && let Some(class) = class_key_of_vftable(&data.name)
        {
            found.insert(data.start);
            bound.insert((data.start, class));
            let mut words = Vec::new();
            for i in 0..MAX_EXPORT_SLOTS {
                let at = data.start as usize + (i * ptr) as usize;
                let word = if ptr == 8 {
                    image.image().read_u64(at)
                } else {
                    image.image().read_u32(at).map(u64::from)
                };
                match word.and_then(rva).filter(|r| image.is_code_rva(*r)) {
                    Some(target) => words.push(target),
                    None => break,
                }
            }
            out.export_slots.insert(data.start, words);
        }
    }
    out.bindings.insert(Source::Export, bound);
    // The classes the exported names name: each exported member's class,
    // through the demangler.
    let mut named = BTreeSet::new();
    match read_pe_exports(image) {
        Ok(exports) => {
            for export in exports {
                for name in export.names() {
                    if !name.starts_with('?') {
                        continue;
                    }
                    let Ok(answer) = rdex::demangle::msvc_structured(name) else {
                        continue;
                    };
                    if let Ok(MsvcSymbol::Function(f)) = &answer.structure
                        && let Some(class) = f.this_class()
                    {
                        named.insert(squeeze(&class.to_string()));
                    } else if let Some(class) = class_key_of_vftable(name) {
                        // A `??_7` names its class in the key's spelling;
                        // its text (`const X::`vftable'`) carries the
                        // display name.
                        if let Ok(text) = rdex::demangle::msvc(name)
                            && let Some(display) = text
                                .strip_prefix("const ")
                                .and_then(|t| t.split("::`vftable'").next())
                        {
                            named.insert(squeeze(display));
                        } else {
                            named.insert(class);
                        }
                    }
                }
            }
        }
        Err(e) => out.notes.push(format!("exports: {e}")),
    }
    out.classes.insert(Source::Export, named);
    match pointer_tables(image, types.as_ref(), &[]) {
        Ok(tables) => {
            let found = out.vtables.entry(Source::Com).or_default();
            for table in tables {
                if matches!(table.shape, TableShape::ComVTable { .. })
                    && let Some(at) = rva(table.va)
                {
                    found.insert(at);
                }
            }
        }
        Err(e) => out.notes.push(format!("pointer_tables: {e}")),
    }
    out.image_base = base;
    // A witness program is the whole program: one image, its classes
    // subclassed by nothing outside it, except where it exports them (the
    // exporting DLL), which the index reads from the image's export table
    // and answers `ExportedClass`. Declared, since the index never assumes
    // it (task P4 fix round 1, C1).
    out.index = types.as_ref().map(|types| {
        VirtualCallIndex::builder()
            .module_with_code(types, SlotCode::of_image(image))
            .whole_program()
            .build()
    });
    // Task K3b: the data map, over the type recovery above.
    let parsed = ParsedImage::new(image);
    let mut inputs = DataMapInputs::new();
    if let Some(types) = &types {
        inputs = inputs.types(types);
    }
    match data_map(&parsed, &inputs, &DataMapOptions::new()) {
        Ok(map) => out.data = data_answers(&map),
        Err(e) => out.notes.push(format!("data_map: {e}")),
    }
    out.data.string_reach = Some(image_references(image));
    out.data.string_takes = Some(image_address_takings(image));
    out.data.access = Some(image_access_widths(image));
    out
}

/// The truth's item kind for a data-map item, or `None` for a kind the
/// truth does not score (unknown bytes).
pub fn truth_kind(kind: &ItemKind) -> Option<&'static str> {
    Some(match kind {
        ItemKind::VTable { .. } => "vtable",
        ItemKind::Rtti(_) => "rtti",
        ItemKind::ImportSlot { .. } => "import-slot",
        ItemKind::CrtTable(CrtTableKind::TlsCallbacks) => "tls-callbacks",
        ItemKind::CrtTable(_) => "crt-table",
        ItemKind::PointerTable { .. } => "pointer-table",
        ItemKind::Pointer { .. } => "pointer",
        // The truth's `pointer` is a global of a pointer type.
        ItemKind::Global {
            ty: GlobalType::Header(HeaderGlobal::GuardCheckIcall),
            ..
        } => "pointer",
        ItemKind::Global {
            ty: GlobalType::Class { .. },
            ..
        } => "global-class",
        ItemKind::Global {
            ty: GlobalType::ClassArray { .. },
            ..
        } => "global-class-array",
        ItemKind::Global { .. } => "global",
        ItemKind::Structure(_) => "structure",
        ItemKind::String { .. } => "string",
        _ => return None,
    })
}

/// The data map's claims in the truth's terms: every item at every level,
/// at its tier, and the CRT tables found.
pub fn data_answers(map: &DataMap) -> DataAnswers {
    let mut out = DataAnswers {
        codes: map
            .diagnostics()
            .entries
            .iter()
            .map(|e| e.code.to_string())
            .collect(),
        ..DataAnswers::default()
    };
    for item in map.walk() {
        if let ItemKind::String { encoding, .. } = &item.kind {
            let encoding = match encoding {
                StringEncoding::Narrow => "narrow",
                StringEncoding::Utf16 => "wide",
                _ => continue,
            };
            out.string_encodings
                .insert((item.tier.name().to_string(), item.start), encoding);
        }
    }
    for item in map.items() {
        if let Some(kind) = truth_kind(&item.kind) {
            // A vtable is the truth's at its address point: past the RTTI
            // meta word the item starts at (task K3e-R1).
            let start = item.address_point().unwrap_or(item.start);
            let key = (item.tier.name().to_string(), kind.to_string(), start);
            out.item_ends.insert(key.clone(), item.end);
            out.items.insert(key);
            note_reach(&mut out, item, kind);
        }
        if let ItemKind::Unknown {
            width: Width::Accessed { bytes, .. },
            ..
        } = &item.kind
        {
            out.widths
                .insert((item.tier.name().to_string(), item.start, u64::from(*bytes)));
        }
        let mut stack: Vec<&rdex::data_map::DataItem> = item.children.iter().collect();
        while let Some(child) = stack.pop() {
            let tier = child.tier.name().to_string();
            if let Some(kind) = truth_kind(&child.kind) {
                out.children
                    .insert((tier.clone(), kind.to_string(), child.start, child.end));
            }
            if let ItemKind::Unknown {
                width: Width::Accessed { bytes, .. },
                ..
            } = &child.kind
            {
                out.child_widths
                    .insert((tier, child.start, child.end, u64::from(*bytes)));
            }
            stack.extend(child.children.iter());
        }
    }
    for item in map.walk() {
        let ItemKind::Global {
            ty: GlobalType::Class { class, .. } | GlobalType::ClassArray { class, .. },
            ..
        } = &item.kind
        else {
            continue;
        };
        let key = match &class.key {
            Some(ClassKey::RttiName(raw)) => class_key_of_unique(raw),
            _ => squeeze(&class.name),
        };
        let tier = item.tier.name().to_string();
        out.classes.insert((tier.clone(), item.start, key));
        if item
            .proofs
            .iter()
            .any(|p| matches!(p.rule_id(), "init.final-store" | "init.constructor-summary"))
        {
            out.s1.insert((tier, item.start));
        }
    }
    for registration in map.atexit() {
        out.atexit
            .insert((registration.tier.name().to_string(), registration.function));
    }
    for table in &map.crt_tables().found {
        if let Some(letter) = table.kind.letter() {
            out.crt.insert((
                table.tier.name().to_string(),
                letter,
                table.start,
                table.end,
            ));
        }
    }
    out
}

/// One metric row: how many the truth holds, how many rdex claimed, how many
/// of the claims are in the truth.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Count {
    pub truth: usize,
    pub claims: usize,
    pub matched: usize,
    /// The truth's items the claims found, where that is not `matched`
    /// (task K3e-R1): a data claim the truth covers without contradicting
    /// it is right, and counts in precision, without being one of the
    /// truth's items of its kind, which recall counts. `None`: `matched`.
    pub recalled: Option<usize>,
}

impl Count {
    fn of<T: Ord>(truth: &BTreeSet<T>, claims: &BTreeSet<T>) -> Count {
        Count {
            truth: truth.len(),
            claims: claims.len(),
            matched: truth.intersection(claims).count(),
            recalled: None,
        }
    }

    /// The truth's items found: what recall counts.
    pub fn found(&self) -> usize {
        self.recalled.unwrap_or(self.matched)
    }

    pub fn add(&mut self, other: Count) {
        self.recalled = match (self.recalled, other.recalled) {
            (None, None) => None,
            _ => Some(self.found() + other.found()),
        };
        self.truth += other.truth;
        self.claims += other.claims;
        self.matched += other.matched;
    }

    /// Precision as a percentage, or `n/a` with no claims.
    pub fn precision(&self) -> String {
        if self.claims == 0 {
            "n/a".into()
        } else {
            format!("{:.2}", 100.0 * self.matched as f64 / self.claims as f64)
        }
    }

    /// Recall as a percentage, or `n/a` with no truth.
    pub fn recall(&self) -> String {
        if self.truth == 0 {
            "n/a".into()
        } else {
            format!("{:.2}", 100.0 * self.found() as f64 / self.truth as f64)
        }
    }
}

/// The metrics of one image, by (metric, source), in a fixed order.
pub type Scores = BTreeMap<(String, String), Count>;

/// The classes that derive from `class`, itself included, by `edges`.
fn derived_closure(
    edges: &BTreeMap<(String, String, bool), Option<i64>>,
    class: &str,
) -> BTreeSet<String> {
    let mut out = BTreeSet::from([class.to_string()]);
    loop {
        let before = out.len();
        for (derived, base, _) in edges.keys() {
            if out.contains(base) {
                out.insert(derived.clone());
            }
        }
        if out.len() == before {
            return out;
        }
    }
}

/// Score `answers` against `truth`; `types` are the call sites' static
/// types from outside, if any.
pub fn score(truth: &Truth, answers: &Answers, types: Option<&SiteTypes>) -> Scores {
    let mut s = Scores::new();
    let mut put = |metric: &str, source: &str, count: Count| {
        s.insert((metric.to_string(), source.to_string()), count);
    };
    let universe = truth.vtable_classes();

    // classes named, by display name: the classes with a vftable and the
    // classes with code in the image and none (`npclass`), so a reader
    // that names a real non-polymorphic class is not charged for it.
    let mut truth_classes: BTreeSet<String> = universe
        .iter()
        .map(|k| {
            truth
                .classes
                .get(*k)
                .map_or_else(|| (*k).to_string(), |(name, _)| squeeze(name))
        })
        .collect();
    truth_classes.extend(truth.npclasses.iter().cloned());
    for source in [Source::Rtti, Source::Export] {
        let claims = answers.classes.get(&source).cloned().unwrap_or_default();
        put("classes", source.name(), Count::of(&truth_classes, &claims));
    }

    // vtables found, per source and over their union.
    let truth_vt: BTreeSet<u32> = truth.vtables.iter().map(|v| v.rva).collect();
    let mut any = BTreeSet::new();
    for source in [Source::Rtti, Source::Export, Source::Com, Source::Rttiless] {
        let claims = answers.vtables.get(&source).cloned().unwrap_or_default();
        any.extend(claims.iter().copied());
        put("vtables", source.name(), Count::of(&truth_vt, &claims));
    }
    put("vtables", "any", Count::of(&truth_vt, &any));

    // class-to-vtable binding: (vtable rva, class key). A vftable ICF shared
    // between classes is one truth pair per class: a reader that names one of
    // them has found one pair, not the vtable's whole truth.
    let truth_bind: BTreeSet<(u32, String)> = truth
        .vtables
        .iter()
        .map(|v| (v.rva, v.class.clone()))
        .collect();
    let mut any = BTreeSet::new();
    for source in [Source::Rtti, Source::Export] {
        let claims = answers.bindings.get(&source).cloned().unwrap_or_default();
        any.extend(claims.iter().cloned());
        put("binding", source.name(), Count::of(&truth_bind, &claims));
    }
    let rttiless_bind = rttiless_bindings(truth, answers);
    any.extend(rttiless_bind.iter().cloned());
    put(
        "binding",
        "rttiless",
        Count::of(&truth_bind, &rttiless_bind),
    );
    put("binding", "any", Count::of(&truth_bind, &any));

    // hierarchy edges among the classes with a vftable. Today only RTTI
    // states an edge; the export table's names state none that rdex reads.
    let truth_edges: BTreeSet<(String, String, bool)> = truth
        .bases
        .keys()
        .filter(|(d, _, _)| universe.contains(d.as_str()))
        .cloned()
        .collect();
    // Claims over the same universe: RTTI also states the bases of a class
    // with no vftable of its own (a base-class descriptor's hierarchy),
    // which the truth does not cover, true or not.
    let claim_edges: BTreeSet<(String, String, bool)> = answers
        .edges
        .keys()
        .filter(|(d, _, _)| universe.contains(d.as_str()))
        .cloned()
        .collect();
    put("edges", "rtti", Count::of(&truth_edges, &claim_edges));
    put("edges", "export", Count::of(&truth_edges, &BTreeSet::new()));
    let truth_off: BTreeSet<(String, String, i64)> = truth
        .bases
        .iter()
        .filter(|((d, _, v), _)| !v && universe.contains(d.as_str()))
        .filter_map(|((d, b, _), o)| o.map(|o| (d.clone(), b.clone(), o)))
        .collect();
    let claim_off: BTreeSet<(String, String, i64)> = answers
        .edges
        .iter()
        .filter(|((d, _, _), _)| universe.contains(d.as_str()))
        .filter_map(|((d, b, _), o)| o.map(|o| (d.clone(), b.clone(), o)))
        .collect();
    put("edge-offsets", "rtti", Count::of(&truth_off, &claim_off));

    // virtual-base displacements: (derived, base, vbptr, vbtable index).
    let truth_pmd: BTreeSet<(String, String, i64, i64)> = truth
        .vbases
        .iter()
        .filter(|((d, _), _)| universe.contains(d.as_str()))
        .map(|((d, b), (p, i))| (d.clone(), b.clone(), *p, *i))
        .collect();
    let claim_pmd: BTreeSet<(String, String, i64, i64)> = answers
        .vbase_pmd
        .iter()
        .filter(|(d, _, _, _)| universe.contains(d.as_str()))
        .cloned()
        .collect();
    put("vbase-pmd", "rtti", Count::of(&truth_pmd, &claim_pmd));

    // slot to function: RTTI's, the vtables found without it, and both.
    put("slots", "rtti", Count::of(&truth.slots, &answers.slots));
    put(
        "slots",
        "rttiless",
        Count::of(&truth.slots, &answers.rttiless_slots),
    );
    let all_slots: BTreeSet<(u32, u32, u32)> = answers
        .slots
        .union(&answers.rttiless_slots)
        .copied()
        .collect();
    put("slots", "any", Count::of(&truth.slots, &all_slots));

    // The `this` offset a constructor leaves each vtable at, over the
    // vtables whose offset the truth states: 0 for a `??_7X@B@`, the
    // direct base's offset for a `??_7X@B<base>@`.
    let truth_offsets = truth_subobject_offsets(truth);
    let known: BTreeSet<u32> = truth_offsets.iter().map(|(rva, _)| *rva).collect();
    let claim_offsets: BTreeSet<(u32, i64)> = answers
        .subobject_offsets
        .iter()
        .filter(|(rva, _)| known.contains(rva))
        .copied()
        .collect();
    put(
        "subobject-offsets",
        "rttiless",
        Count::of(&truth_offsets, &claim_offsets),
    );

    // Slot prototypes and field offsets: rdex answers none of them today.
    // The truth is counted so the zero has a denominator.
    let protos = truth
        .slot_protos
        .iter()
        .filter(|(c, _, _)| universe.contains(c.as_str()))
        .count();
    put(
        "slot-protos",
        "none",
        Count {
            truth: protos,
            ..Count::default()
        },
    );
    let fields = truth
        .fields
        .iter()
        .filter(|(c, _, _)| universe.contains(c.as_str()))
        .count();
    put(
        "fields",
        "none",
        Count {
            truth: fields,
            ..Count::default()
        },
    );

    // Virtual call sites. Without a static type rdex resolves none (it has
    // no call-site dataflow of its own yet: `none`). With one from outside,
    // each source answers the slot query from what it recovered.
    let sites: Vec<&TruthSite> = truth.sites.iter().filter(|s| s.call.is_some()).collect();
    let none = Count {
        truth: sites.len(),
        ..Count::default()
    };
    put("vcall-exact", "none", none);
    put("vcall-contained", "none", none);
    put("vcall-setsize", "none", Count::default());
    if let Some(types) = types {
        for source in [Source::Rtti, Source::Export] {
            let (mut exact, mut contained, mut size) =
                (Count::default(), Count::default(), Count::default());
            for site in &sites {
                let (Some(class), Some(slot)) = (types.of(truth.program(), &site.id), site.slot)
                else {
                    continue;
                };
                exact.truth += 1;
                contained.truth += 1;
                let set = slot_query(answers, source, class, slot);
                if set.is_empty() {
                    continue;
                }
                exact.claims += 1;
                contained.claims += 1;
                size.claims += 1;
                size.matched += set.len();
                exact.matched += usize::from(site.exactly(&set));
                contained.matched += usize::from(site.contained_in(&set));
            }
            let name = format!("{}+type", source.name());
            put("vcall-exact", &name, exact);
            put("vcall-contained", &name, contained);
            put("vcall-setsize", &name, size);
        }
    }
    if truth.data.present {
        s.extend(score_data(truth, &answers.data));
    }
    s
}

/// The data map's claims in the truth's terms (task K3a), each at its proof
/// tier (`proven`, `inferred`, `candidate`). Empty today: nothing in rdex
/// builds a data map yet (task K3b fills this from `rdex::data_map`), so
/// every data figure is RED, and visibly so rather than missing.
#[derive(Debug, Default, Clone)]
pub struct DataAnswers {
    /// (tier, item kind, start rva).
    pub items: BTreeSet<(String, String, u32)>,
    /// (tier, item kind, start rva) -> end rva of each top-level item (task
    /// K3e-R1: a claim is judged over its extent); a claim with none here
    /// covers its first byte.
    pub item_ends: BTreeMap<(String, String, u32), u32>,
    /// (tier, global rva, class key) of each global a class is claimed for.
    pub classes: BTreeSet<(String, u32, String)>,
    /// (tier, rva, width in bytes) of each item a width is claimed for.
    pub widths: BTreeSet<(String, u32, u64)>,
    /// (tier, start rva) -> `narrow` or `wide`, the encoding of each string
    /// claimed, at any level (task K3h).
    pub string_encodings: BTreeMap<(String, u32), &'static str>,
    /// (tier, table letter, `__x?_a`, `__x?_z`) of each CRT table found.
    pub crt: BTreeSet<(String, char, u32, u32)>,
    /// (tier, registered function rva) of each `atexit` entry.
    pub atexit: BTreeSet<(String, u32)>,
    /// The RVAs the image references (task K3f, [`image_references`]): a
    /// string literal is in the string metric's scope when its RVA is one.
    /// `None`: no image was read, and every literal is in scope.
    pub string_reach: Option<BTreeSet<u32>>,
    /// The RVAs the image's code takes the address of (task K3h,
    /// [`image_address_takings`]): a string claimed at a suffix of a literal
    /// is right only where one of these starts it. `None`: no image was
    /// read, and no suffix is right.
    pub string_takes: Option<BTreeSet<u32>>,
    /// (tier, item kind, start rva) -> the positive rule the claim meets
    /// that can put it outside the PDB truth's reach ([`Reach`]). Whether
    /// it does is [`outside_the_truths_reach`]'s, against the truth.
    pub reach: BTreeMap<(String, String, u32), Reach>,
    /// (container's tier, start rva, child's item kind) for each child that
    /// starts where its header-directory container does.
    pub nested: BTreeSet<(String, u32, String)>,
    /// (tier, item kind, start rva, end rva) of every item below the top
    /// level (task K3e): judged by containment, not by start.
    pub children: BTreeSet<(String, String, u32, u32)>,
    /// (tier, start rva, end rva, width) of each accessed item below the top
    /// level (task K3e).
    pub child_widths: BTreeSet<(String, u32, u32, u64)>,
    /// (tier, rva) of each global whose class S1 named (a final-store or a
    /// constructor-summary proof; task K3e, design D3's falsifier).
    pub s1: BTreeSet<(String, u32)>,
    /// The eval's own measure of the width the code accesses each address
    /// at (task K3e, [`image_access_widths`]): width is judged as the access
    /// width, not the declared type's. `None`: no image was read, and a
    /// width is judged against the truth's base type.
    pub access: Option<BTreeMap<u32, u64>>,
    /// The codes of the map's diagnostics (task K3h: the stripped witness
    /// holds each removed source to its code).
    pub codes: BTreeSet<String>,
}

// ---------------------------------------------------------------------------
// The stripped witness (task K3h)
// ---------------------------------------------------------------------------

/// The code each removed source must produce on a stripped variant (the K3
/// design's "The stripped witness"): (whether the variant removes the debug
/// directory, whether it strips the relocations) -> the codes. POGO lives in
/// the debug directory, so its absence is `PE0245`; stripped relocations are
/// `PE0260`. Overwritten RTTI names remove no source the map can detect —
/// the descriptors are still there, under other names — so they have no
/// code: the eval judges the classes by the descriptor they name.
pub fn expected_codes(removes_debug: bool, removes_relocations: bool) -> Vec<&'static str> {
    let mut out = Vec::new();
    if removes_debug {
        out.push(rdex::diagnostics::POGO_ABSENT);
    }
    if removes_relocations {
        out.push(rdex::diagnostics::RELOCATIONS_STRIPPED);
    }
    out
}

/// The data map's answers on a stripped variant of `original`, in the
/// terms of `original`'s truth (task K3h): the truth is shared, so what the
/// eval measures from the binary itself — which literals the image
/// references, the widths the code accesses — is taken from `original`, and
/// a class named by an overwritten descriptor (`renamed`, (original,
/// neutral) whole descriptor names) is judged under the name it replaced.
pub fn variant_answers(
    original: &PeImage,
    variant: &PeImage,
    renamed: &[(String, String)],
) -> Answers {
    let mut out = answers(variant);
    out.data.string_reach = Some(image_references(original));
    out.data.string_takes = Some(image_address_takings(original));
    out.data.access = Some(image_access_widths(original));
    let back: BTreeMap<String, String> = renamed
        .iter()
        .map(|(o, n)| (class_key_of_unique(n), class_key_of_unique(o)))
        .collect();
    out.data.classes = std::mem::take(&mut out.data.classes)
        .into_iter()
        .map(|(tier, rva, key)| {
            let key = back.get(&key).cloned().unwrap_or(key);
            (tier, rva, key)
        })
        .collect();
    out
}

/// One claim a stripped variant makes wrong that the full build does not
/// (task K3h).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct NewWrong {
    pub tier: String,
    /// The row: an item kind (`<kind>` or `<kind>-child`), `width`,
    /// `width-child`, `class`, `crt` or `atexit`.
    pub kind: String,
    /// Where, and what was claimed.
    pub detail: String,
}

/// The ceiling on the wrong claims a stripped variant makes that its full
/// build does not, per (variant key, row, tier), summed over the sixteen
/// `globals` builds; a row not listed has cap 0, and growth past a cap
/// turns `cargo xtask class-eval --witness` red. Every row here is a defect
/// with its root cause named, kept visible, not excused: the cap is the
/// measured count, and it only goes down as the cause is fixed.
///
/// measured: 2026-10-10 by `cargo xtask class-eval --witness rdex/tests/class_witness`
/// (task K3h-f: every row is at 0, so none is listed).
///
/// The rows K3h measured and K3h-f fixed, kept so a row that comes back can
/// be read against its old cause:
/// * `string`, inferred, 18 on `norelocs` and `stripped`: strings read from
///   a pointer word. 3 were loads through the word (`call [X]`), which
///   never start a string now (`code_scan`'s `DataReference::taken`); 7 the
///   code takes the address of for real (`lea rcx, [__dyn_tls_init_callback]`),
///   refused where the relocations were not read and the "string" ends
///   inside one aligned word whose value is an image address
///   (`references.rs`); 8 were tail-merged suffixes (`"__ptr64" + 2`), right
///   by [`tail_merged`].
/// * `width` 17 and `width-child` 26, proven, on `norelocs` and `stripped`:
///   indexed absolute operands (`mov ecx, [edx*4 + g_const_table]`) counted
///   as scalar accesses at the displacement; the code scan keeps them as
///   array-base hints only, which [`fixed_memory_address`] states for the
///   eval.
pub const VARIANT_WRONG_CAPS: &[(&str, &str, &str, usize)] = &[];

/// The cap [`VARIANT_WRONG_CAPS`] holds a row to, 0 for a row it does not
/// list.
pub fn variant_wrong_cap(variant: &str, kind: &str, tier: &str) -> usize {
    VARIANT_WRONG_CAPS
        .iter()
        .find(|(v, k, t, _)| *v == variant && *k == kind && *t == tier)
        .map_or(0, |(_, _, _, cap)| *cap)
}

/// The rows over their cap: `totals` is the new wrong claims by (variant
/// key, row, tier), summed over the builds measured.
pub fn variant_wrong_over_caps(totals: &BTreeMap<(String, String, String), usize>) -> Vec<String> {
    totals
        .iter()
        .filter(|((v, k, t), n)| **n > variant_wrong_cap(v, k, t))
        .map(|((v, k, t), n)| {
            format!(
                "{n} {t} {k} claims on the `{v}` variants are wrong where the full builds' are not, above VARIANT_WRONG_CAPS ({}): with fewer sources the map said something wrong; read them with CLASS_EVAL_DIFF=1",
                variant_wrong_cap(v, k, t)
            )
        })
        .collect()
}

/// The judged claims of `variant` that are wrong and not wrong on the full
/// build (`full`), at the proven and inferred tiers (task K3h: with fewer
/// sources the map must say less, never something wrong; a claim wrong on
/// the full build too is the full build's finding, reported there).
pub fn new_wrong_claims(truth: &Truth, full: &DataAnswers, variant: &DataAnswers) -> Vec<NewWrong> {
    let wrong = |answers: &DataAnswers| -> BTreeSet<(String, String, u32)> {
        let mut judged = judge_items(truth, answers);
        judged.extend(judge_widths(truth, answers));
        judged
            .into_iter()
            .filter(|((_, tier), _)| tier == "proven" || tier == "inferred")
            .flat_map(|((kind, tier), row)| {
                row.wrong
                    .into_iter()
                    .map(move |(start, _)| (tier.clone(), kind.clone(), start))
            })
            .collect()
    };
    let before = wrong(full);
    let mut out: Vec<NewWrong> = wrong(variant)
        .difference(&before)
        .map(|(tier, kind, start)| NewWrong {
            tier: tier.clone(),
            kind: kind.clone(),
            detail: format!("{start:#x}"),
        })
        .collect();
    let new = |tier: &str, kind: &str, detail: String| NewWrong {
        tier: tier.to_string(),
        kind: kind.to_string(),
        detail,
    };
    // A class the variant names at a global that is not the truth's class
    // there nor a base of it (`data-class-atleast`), and that the full
    // build does not name.
    let truth_classes: BTreeSet<(u32, String)> = truth
        .data
        .gdata
        .iter()
        .filter_map(|d| Some((d.rva, d.class.clone()?)))
        .collect();
    for (tier, rva, class) in &variant.classes {
        let right = truth_classes
            .iter()
            .any(|(r, c)| r == rva && (c == class || derives_from(truth, c, class)));
        if (tier == "proven" || tier == "inferred")
            && !right
            && !full.classes.contains(&(tier.clone(), *rva, class.clone()))
        {
            out.push(new(tier, "class", format!("{class} at {rva:#x}")));
        }
    }
    // A CRT table's bounds or an `atexit` entry the truth does not state.
    let strict = |tier: &str| tier == "proven" || tier == "inferred";
    for claim @ (tier, letter, a, z) in &variant.crt {
        if strict(tier)
            && truth.data.crt.get(letter) != Some(&(*a, *z))
            && !full.crt.contains(claim)
        {
            out.push(new(tier, "crt", format!("__x{letter} at {a:#x}..{z:#x}")));
        }
    }
    let registered: BTreeSet<u32> = truth.data.atexits.iter().map(|(f, _, _)| *f).collect();
    for claim @ (tier, function) in &variant.atexit {
        if strict(tier) && !registered.contains(function) && !full.atexit.contains(claim) {
            out.push(new(tier, "atexit", format!("{function:#x}")));
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Claims outside the truth's reach (task K3c, part 1)
// ---------------------------------------------------------------------------

/// A positive rule that can put a data-map claim outside what the PDB truth
/// can judge, as `function_map_host_oracle.rs` keeps "a start in code whose
/// PDB module carries no procedure record (the reference cannot judge it)"
/// apart. A claim lands in the bucket only on one of these rules **and** the
/// truth's own spelling at its start, never because it went unmatched; it is
/// then neither right nor wrong, counted by reason, and left out of
/// precision.
///
/// Task K3e-R1 judges by coverage ([`judge`]): a claim no truth record
/// covers is unjudged on that rule alone. A reach rule is kept only where
/// it judges what coverage cannot, a claim the truth covers and spells
/// otherwise. The rule for a `switch` jump table (the truth's silence at
/// its start, or the compiler's nameless size-0 label there) was removed:
/// a size-0 record covers no byte, so coverage leaves such a table
/// unjudged by itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Reach {
    /// A structure a PE data directory states (or a debug entry's payload,
    /// inside the range the debug directory states) whose start the truth
    /// gives only the kinds the structure's own children claim there.
    HeaderDirectory,
    /// The load config's `SecurityCookie`, which the PDB types as an
    /// unnamed aggregate rather than a scalar.
    SecurityCookie,
}

impl Reach {
    /// The bucket's short key, as the report and the scores spell it.
    pub fn key(self) -> &'static str {
        match self {
            Reach::HeaderDirectory => "header-directory",
            Reach::SecurityCookie => "security-cookie",
        }
    }

    /// Why the truth cannot judge a claim of this category.
    pub fn reason(self) -> &'static str {
        match self {
            Reach::HeaderDirectory => {
                "a structure lying inside the range a PE data directory states (the import and debug directories, .pdata, the relocations, the IAT) whose start the truth gives only the kind a child of the structure claims there (the first IAT slot at the import address table's start): the linker writes the container with no PDB data symbol, so the reference judges the child and cannot judge the container"
            }
            Reach::SecurityCookie => {
                "the load config's SecurityCookie where the PDB types `__security_cookie` as a 64-byte unnamed aggregate (`<unnamed-tag>`, on all 16 globals builds, x86 and x64, since the truth takes the largest of a global's records: the PDB also holds an `unsigned int` or `unsigned __int64` record for it, and `__security_cookie_complement` starts 64 bytes after it): the reference spells no scalar there, so it cannot judge the kind"
            }
        }
    }

    /// Every category, in the report's order.
    pub const ALL: [Reach; 2] = [Reach::HeaderDirectory, Reach::SecurityCookie];
}

/// The data directories whose stated ranges the PDB holds no symbol for
/// (`IMAGE_DIRECTORY_ENTRY_*`): export, import, resource, exception,
/// base relocations, debug, IAT, delay import, CLR header. The load config
/// (10) and the TLS directory (9) are left out: the CRT defines them as
/// `_load_config_used` and `_tls_used`, which the truth does judge.
const UNSYMBOLED_DIRECTORIES: [u8; 9] = [0, 1, 2, 3, 5, 6, 12, 13, 14];

/// The positive rule `item` meets, if any (from the map alone).
fn reach_rule(item: &rdex::data_map::DataItem) -> Option<Reach> {
    use rdex::data_map::HeaderStructure;
    use rdex::evidence::ProofStep;
    match &item.kind {
        ItemKind::Structure(s)
            if !matches!(
                s,
                HeaderStructure::LoadConfig | HeaderStructure::TlsDirectory
            ) && item.proofs.iter().any(|p| {
                matches!(p, ProofStep::HeaderStated { directory, .. }
                    if UNSYMBOLED_DIRECTORIES.contains(directory))
            }) =>
        {
            Some(Reach::HeaderDirectory)
        }
        ItemKind::Global {
            ty: GlobalType::Header(HeaderGlobal::SecurityCookie),
            ..
        } if item.proofs.iter().any(
            |p| matches!(p, ProofStep::HeaderStated { field, .. } if field == "SecurityCookie"),
        ) =>
        {
            Some(Reach::SecurityCookie)
        }
        _ => None,
    }
}

/// Record the reach rule `item` (scored as `kind`) meets, and the kinds of
/// the descendants that start where it does.
fn note_reach(out: &mut DataAnswers, item: &rdex::data_map::DataItem, kind: &str) {
    let Some(rule) = reach_rule(item) else {
        return;
    };
    let tier = item.tier.name().to_string();
    out.reach
        .insert((tier.clone(), kind.to_string(), item.start), rule);
    let mut level = item.children.as_slice();
    while let Some(child) = level.first().filter(|c| c.start == item.start) {
        if let Some(k) = truth_kind(&child.kind) {
            out.nested.insert((tier.clone(), item.start, k.to_string()));
        }
        level = child.children.as_slice();
    }
}

/// Whether the claim of `kind` at `start` (at `tier`) is outside the
/// truth's reach, and why. `truth_starts` holds every start the truth
/// gives an item of any scored kind: a claim where the truth states an
/// item is judged, so a genuine kind mismatch stays wrong.
pub fn outside_the_truths_reach(
    truth: &Truth,
    truth_starts: &BTreeSet<u32>,
    answers: &DataAnswers,
    tier: &str,
    kind: &str,
    start: u32,
) -> Option<Reach> {
    let rule = *answers
        .reach
        .get(&(tier.to_string(), kind.to_string(), start))?;
    match rule {
        // The truth states, at the start, only kinds that a child of the
        // directory claims at that same start (the first IAT slot at the
        // import address table's start): the truth judges the child, and
        // has nothing to say of its container. Where the truth states no
        // kind there, coverage judges the claim (task K3e-R1).
        Reach::HeaderDirectory => {
            if !truth_starts.contains(&start) {
                return None;
            }
            let held: BTreeSet<&str> = answers
                .nested
                .iter()
                .filter(|(t, at, _)| t == tier && *at == start)
                .map(|(_, _, k)| k.as_str())
                .collect();
            truth
                .data
                .items(&truth.vtables)
                .iter()
                .filter(|(_, starts)| starts.contains(&start))
                .all(|(k, _)| held.contains(k))
                .then_some(rule)
        }
        // The truth states an item here, with the PDB's own type: the
        // bucket holds the claim only when that type is the unnamed
        // aggregate under the cookie's own name.
        Reach::SecurityCookie => truth
            .data
            .gdata
            .iter()
            .any(|d| {
                d.rva == start
                    && d.name.trim_start_matches('_') == "security_cookie"
                    && d.class.as_deref() == Some("<unnamed-tag>@@")
            })
            .then_some(rule),
    }
}

/// The level a data claim is scored at: the top-level items, or the
/// children below them (task K3e).
pub const DATA_CLAIM_LEVELS: &[&str] = &["", "-child"];

/// One row of judged claims: what the truth judges right and wrong, the
/// claims no truth record covers, those a reach rule puts outside the
/// truth's reach, and the truth's items of the kind the claims found.
#[derive(Debug, Default, Clone)]
pub struct Judged {
    pub right: Vec<u32>,
    /// (start, end) of each wrong claim.
    pub wrong: Vec<(u32, u32)>,
    /// The starts of the unjudged claims, by why (task K3h).
    pub unjudged: BTreeMap<Unjudged, Vec<u32>>,
    pub reach: BTreeMap<Reach, usize>,
    pub found: BTreeSet<u32>,
}

impl Judged {
    /// File one claim at `[start, end)` under its judgment.
    pub fn record(&mut self, judgment: Judgment, start: u32, end: u32) {
        match judgment {
            Judgment::Right => self.right.push(start),
            Judgment::Wrong => self.wrong.push((start, end)),
            Judgment::Unjudged(why) => self.unjudged.entry(why).or_default().push(start),
        }
    }

    /// The unjudged claims for `why`.
    pub fn unjudged(&self, why: Unjudged) -> &[u32] {
        self.unjudged.get(&why).map_or(&[], Vec::as_slice)
    }
}

/// Every item claim the data map makes, judged (task K3e-R1), by (`<kind>`
/// or `<kind>-child`, tier): a top-level claim on a reach rule leaves for
/// its bucket first; every other claim is judged by [`judge`], at its
/// start and over its extent.
pub fn judge_items(truth: &Truth, answers: &DataAnswers) -> BTreeMap<(String, String), Judged> {
    let all = truth.data.items(&truth.vtables);
    let (scoped, _) = string_scope(all.clone(), answers);
    let truth_starts: BTreeSet<u32> = scoped.values().flatten().copied().collect();
    let empty = BTreeSet::new();
    let mut out: BTreeMap<(String, String), Judged> = BTreeMap::new();
    for (tier, kind, start) in &answers.items {
        let row = out.entry((kind.clone(), tier.clone())).or_default();
        if let Some(reach) =
            outside_the_truths_reach(truth, &truth_starts, answers, tier, kind, *start)
        {
            *row.reach.entry(reach).or_default() += 1;
            continue;
        }
        let end = answers
            .item_ends
            .get(&(tier.clone(), kind.clone(), *start))
            .copied()
            .unwrap_or_else(|| start.saturating_add(1));
        if scoped.get(kind.as_str()).unwrap_or(&empty).contains(start) {
            row.found.insert(*start);
        }
        let verdict = if text_claim(truth, answers, tier, kind, *start, end)
            || tail_merged(truth, answers, tier, kind, *start, end)
        {
            Judgment::Right
        } else {
            judge(truth, &all, kind, *start, end)
        };
        row.record(verdict, *start, end);
    }
    for (tier, kind, start, end) in &answers.children {
        let row = out
            .entry((format!("{kind}-child"), tier.clone()))
            .or_default();
        let verdict = if text_claim(truth, answers, tier, kind, *start, *end) {
            Judgment::Right
        } else {
            judge(truth, &all, kind, *start, *end)
        };
        row.record(verdict, *start, *end);
    }
    out
}

/// Whether a string claim at `[start, end)` lies inside a character array
/// of the truth whose element type its encoding matches (task K3h): a
/// `char[N]` or `wchar_t[N]` global holding terminated text is a `String`
/// in the map, the bytes the PDB types as an array of characters, so the
/// claim is right there although the truth's item at its start is a
/// `global`. A narrow string in a `wchar_t` array, or one running past the
/// array's end, is judged as any other claim.
pub fn text_claim(
    truth: &Truth,
    answers: &DataAnswers,
    tier: &str,
    kind: &str,
    start: u32,
    end: u32,
) -> bool {
    if kind != "string" {
        return false;
    }
    let Some(encoding) = answers.string_encodings.get(&(tier.to_string(), start)) else {
        return false;
    };
    truth.data.gdata.iter().any(|d| {
        d.text_encoding() == Some(*encoding)
            && d.rva <= start
            && u64::from(end) <= u64::from(d.rva) + d.size
    })
}

/// Whether a string claim at `[start, end)` is a tail-merged suffix of a
/// literal of the truth (task K3h). MSVC stores identical string tails
/// once: `"__ptr64" + 2` is the literal `"ptr64"` the undecorator hands on,
/// and it has no `??_C@` record of its own. The claim is right when it
/// starts inside a literal (past its first byte), ends at the literal's own
/// terminator, its encoding is the literal's (a wide suffix at a whole code
/// unit), and the code takes its start's address
/// ([`DataAnswers::string_takes`]: a `lea`, a `push` or a `mov` of the
/// immediate, a relocated immediate). A suffix nothing takes, or one that
/// stops short of the terminator, is judged as any other claim.
pub fn tail_merged(
    truth: &Truth,
    answers: &DataAnswers,
    tier: &str,
    kind: &str,
    start: u32,
    end: u32,
) -> bool {
    if kind != "string" {
        return false;
    }
    let (Some(takes), Some(encoding)) = (
        &answers.string_takes,
        answers.string_encodings.get(&(tier.to_string(), start)),
    ) else {
        return false;
    };
    if !takes.contains(&start) {
        return false;
    }
    let unit = if *encoding == "wide" { 2 } else { 1 };
    truth
        .data
        .strings
        .range(..start)
        .next_back()
        .is_some_and(|literal| {
            let Some(bytes) = truth.data.string_bytes.get(literal) else {
                return false;
            };
            truth.data.string_encodings.get(literal).map(String::as_str) == Some(*encoding)
                && u64::from(end) == u64::from(*literal) + bytes
                && (start - literal).is_multiple_of(unit)
        })
}

/// Every width claim judged (task K3e-R1), by (`width` or `width-child`,
/// tier). A width is about the bytes at its start: the claim covers
/// `[start, start + width)`. Unjudged where no truth record covers its
/// start; at a typed global's start, right when the code's accesses there
/// summarise to it (with no measure of the accesses, a unit test: when it
/// is the declared base type's size); elsewhere right when the truth
/// covers it without contradiction (inside an item at a place its type
/// allows, or at a public that states no type) and the accesses agree.
pub fn judge_widths(truth: &Truth, answers: &DataAnswers) -> BTreeMap<(String, String), Judged> {
    let truth_widths: BTreeMap<u32, u64> = truth
        .data
        .gdata
        .iter()
        .filter(|d| matches!(d.kind.as_str(), "global" | "pointer" | "pointer-table"))
        .filter_map(|d| Some((d.rva, d.width.filter(|w| *w > 0)?)))
        .collect();
    let mut out: BTreeMap<(String, String), Judged> = BTreeMap::new();
    let mut one = |level: &str, tier: &str, start: u32, end: u32, width: u64| {
        let row = out
            .entry((level.to_string(), tier.to_string()))
            .or_default();
        let access_ok = match &answers.access {
            Some(access) => access.get(&start) == Some(&width),
            None => truth_widths.get(&start).is_none_or(|w| *w == width),
        };
        let (covered, kindless) = covers(truth, start);
        let verdict = if let Some(declared) = truth_widths.get(&start) {
            let ok = match &answers.access {
                Some(_) => access_ok,
                None => *declared == width,
            };
            if ok && level == "width" {
                row.found.insert(start);
            }
            if ok { Judgment::Right } else { Judgment::Wrong }
        } else if !covered {
            Judgment::Unjudged(Unjudged::NoRecord)
        } else if !access_ok {
            Judgment::Wrong
        } else if kindless {
            Judgment::Right
        } else {
            match placement(truth, start, end, "unknown") {
                Placement::Fits => Judgment::Right,
                Placement::LayoutUnknown => Judgment::Unjudged(Unjudged::LayoutUnknown),
                Placement::No => Judgment::Wrong,
            }
        };
        row.record(verdict, start, end);
    };
    for (tier, start, width) in &answers.widths {
        let end = u32::try_from(u64::from(*start).saturating_add(*width)).unwrap_or(u32::MAX);
        one("width", tier, *start, end, *width);
    }
    for (tier, start, end, width) in &answers.child_widths {
        one("width-child", tier, *start, *end, *width);
    }
    out
}

/// Every judged data-map claim the truth contradicts, as `tier kind rva`
/// with what the truth states there (task K3c), and the claims no truth
/// record covers, per kind and tier with examples (task K3e-R1), for
/// reading a precision below 100% back to its cause.
pub fn data_differences(truth: &Truth, answers: &DataAnswers) -> Vec<String> {
    if !truth.data.present {
        return Vec::new();
    }
    let items = truth.data.items(&truth.vtables);
    let mut out = Vec::new();
    let mut judged = judge_items(truth, answers);
    judged.extend(judge_widths(truth, answers));
    for ((kind, tier), row) in &judged {
        for (start, end) in &row.wrong {
            let there: Vec<String> = items
                .iter()
                .filter(|(_, s)| s.contains(start))
                .map(|(k, _)| (*k).to_string())
                .chain(
                    truth
                        .data
                        .gdata
                        .iter()
                        .filter(|d| {
                            d.rva <= *start && u64::from(*start) < u64::from(d.rva) + d.size.max(1)
                        })
                        .map(|d| {
                            format!("{} ({} at {:#x}, {} bytes)", d.name, d.kind, d.rva, d.size)
                        }),
                )
                .collect();
            out.push(format!(
                "data: {tier} {kind} at {start:#x}..{end:#x}: the truth states {there:?}"
            ));
        }
    }
    // The `atexit` entries the truth does not register (task K3e-R1).
    let registered: BTreeSet<u32> = truth.data.atexits.iter().map(|(f, _, _)| *f).collect();
    for (tier, function) in &answers.atexit {
        if !registered.contains(function) {
            out.push(format!(
                "data: {tier} atexit entry {function:#x}: the truth registers no such function"
            ));
        }
    }
    for ((kind, tier), row) in &judged {
        for (why, starts) in &row.unjudged {
            let examples: Vec<String> = starts
                .iter()
                .take(UNJUDGED_EXAMPLES)
                .map(|rva| format!("{rva:#x}"))
                .collect();
            out.push(format!(
                "data: unjudged {tier} {kind} ({}): {} claim(s), e.g. {}",
                why.reason(),
                starts.len(),
                examples.join(", ")
            ));
        }
    }
    out
}

/// How many unjudged addresses a finding or the report lists per row.
pub const UNJUDGED_EXAMPLES: usize = 6;

/// The metric name of a reach bucket's row: `reach <kind> <category>`.
pub fn reach_metric(kind: &str, reach: Reach) -> String {
    format!("reach {kind} {}", reach.key())
}

/// The metric name of the unjudged claims of a kind at a level, for one
/// reason (task K3e-R1; task K3h the reason): `unjudged <kind>`,
/// `unjudged <kind>-child`, `unjudged width` where no record covers them,
/// `unjudged <kind> layout-unknown` where the layout is unknown.
pub fn unjudged_metric(kind_level: &str, why: Unjudged) -> String {
    match why {
        Unjudged::NoRecord => format!("unjudged {kind_level}"),
        Unjudged::LayoutUnknown => format!("unjudged {kind_level} {}", why.key()),
    }
}

/// Every unjudged row's `<kind>` or `<kind>-child`, in the report's order:
/// the item kinds, then the widths.
pub fn unjudged_rows() -> Vec<String> {
    DATA_KINDS
        .iter()
        .flat_map(|k| DATA_CLAIM_LEVELS.iter().map(move |l| format!("{k}{l}")))
        .chain(["width".to_string(), "width-child".to_string()])
        .collect()
}

/// The ceiling on the claims the truth cannot judge, per kind, level, tier
/// and reason, summed over the sixteen `globals` witness builds (task
/// K3e-R1; task K3h the reason): `(kind or kind-child, tier, reason, cap)`,
/// a row not listed has cap 0. An unjudged claim is left out of precision,
/// so a map that grows claims in the PDB's blind spots would otherwise look
/// no worse; growth past a cap turns `cargo xtask class-eval --witness` red
/// (the command holds the sum over all sixteen builds; since task K3h the
/// gate's replay pins one, `globals-x86-nogr-o2-md`, whose own unjudged
/// rows `replay.expected` holds; `class_witness_replay.rs` holds the rule).
///
/// measured: 2026-10-09 by `cargo xtask class-eval --witness rdex/tests/class_witness`;
/// the `layout unknown` rows 2026-10-10, after the truth's layouts (task K3h);
/// `width` no-record 2026-10-10 again, after task K3h-f (108 -> 106: an
/// access group is one item, and an indexed operand no access)
pub const UNJUDGED_CAPS: &[(&str, &str, Unjudged, usize)] = &[
    // Literals the code references that no `??_C@` public names: a run of
    // characters inside an array, or a CRT string with a local name only.
    ("string", "inferred", Unjudged::NoRecord, 24),
    // The switch tables (no data symbol; the compiler's label is size 0),
    // and the bracket-shaped runs no `.CRT$` group holds.
    ("pointer-table", "proven", Unjudged::NoRecord, 46),
    ("pointer-table", "candidate", Unjudged::NoRecord, 60),
    // Relocated words between the PDB's data symbols (CRT data of internal
    // linkage); among the children, the words of the candidate pointer
    // tables no record covers and (task K3e-R1) the 40 vftable meta words no vftable record before
    // them covers.
    ("pointer", "proven", Unjudged::NoRecord, 458),
    ("pointer-child", "proven", Unjudged::NoRecord, 160),
    // Header-directory structures the PDB names nothing in.
    ("structure", "proven", Unjudged::NoRecord, 120),
    ("width", "proven", Unjudged::NoRecord, 106),
    // Task K3h, `layout unknown`: claims inside a truth item whose type the
    // truth lays out no fields of. Until the truth carried a layout for
    // every aggregate global (`layout`/`member` records, task K3h item 1)
    // they were 6,076 pointers, 172 pointer children, 384 widths, 16 width
    // children and 24 pointer tables, nearly all in the /MT builds' CRT
    // structures and class arrays. What is left is one pointer and one
    // width on each /O2 build, past the part of `gw::g_vderived` its type
    // places (its virtual base `VBase`'s vfptr and field): the type does
    // not fix a virtual base's offset.
    ("pointer", "proven", Unjudged::LayoutUnknown, 4),
    ("pointer-child", "proven", Unjudged::LayoutUnknown, 4),
    ("width", "proven", Unjudged::LayoutUnknown, 4),
    ("width-child", "proven", Unjudged::LayoutUnknown, 4),
];

/// The cap `UNJUDGED_CAPS` holds a row to, 0 for a row it does not list.
pub fn unjudged_cap(kind: &str, tier: &str, why: Unjudged) -> usize {
    UNJUDGED_CAPS
        .iter()
        .find(|(k, t, w, _)| *k == kind && *t == tier && *w == why)
        .map_or(0, |(_, _, _, cap)| *cap)
}

/// The rows over their cap: `totals` is the unjudged claims by (kind or
/// kind-child, tier, reason), summed over the images measured.
pub fn unjudged_over_caps(totals: &BTreeMap<(String, String, Unjudged), usize>) -> Vec<String> {
    let mut red = Vec::new();
    for ((kind, tier, why), n) in totals {
        let cap = unjudged_cap(kind, tier, *why);
        if *n > cap {
            red.push(format!(
                "{n} {tier} {kind} claims are unjudged ({}), above UNJUDGED_CAPS ({cap}): a source claims more in the PDB's blind spots; read them with CLASS_EVAL_DIFF=1, and raise the cap only with the reason",
                why.reason()
            ));
        }
    }
    red
}

/// The data metric (task K3a; the "oracle and its floors" of the K3 design):
/// precision and recall per item kind and per tier, plus the class of each
/// typed global (exact, and at-least: a claimed class the truth's class
/// derives from), the widths, the CRT and TLS tables' bounds and the
/// `atexit` entries. A row is written where the truth or a claim has
/// something, so a claim of a kind the truth lacks still shows.
///
/// Task K3e-R1: a claim is wrong only where a truth record covers its
/// address and contradicts it ([`judge`]); one no record covers is
/// unjudged, counted in its own row (`unjudged <kind>`), and precision is
/// over the judged claims. Task K3h: so is one inside an item whose layout
/// the truth does not give (`unjudged <kind> layout-unknown`). Recall
/// counts the truth's items of the kind the claims found by their start.
pub fn score_data(truth: &Truth, answers: &DataAnswers) -> Scores {
    let mut s = Scores::new();
    let (items, outside) = string_scope(truth.data.items(&truth.vtables), answers);
    if outside > 0 {
        s.insert(
            (STRING_OUTSIDE_SCOPE.to_string(), "scope".to_string()),
            Count {
                truth: outside,
                ..Count::default()
            },
        );
    }
    let empty = BTreeSet::new();
    let mut put = |metric: &str, tier: &str, count: Count| {
        if count.truth > 0 || count.claims > 0 {
            s.insert((metric.to_string(), tier.to_string()), count);
        }
    };
    let judged = judge_items(truth, answers);
    let widths = judge_widths(truth, answers);
    let blank = Judged::default();
    for tier in DATA_TIERS {
        let row = |kind: &str| {
            judged
                .get(&(kind.to_string(), (*tier).to_string()))
                .unwrap_or(&blank)
        };
        for kind in DATA_KINDS {
            let top = row(kind);
            for (reach, n) in &top.reach {
                put(
                    &reach_metric(kind, *reach),
                    tier,
                    Count {
                        claims: *n,
                        ..Count::default()
                    },
                );
            }
            let truth_set = items.get(kind).unwrap_or(&empty);
            put(
                &format!("data-{kind}"),
                tier,
                Count {
                    truth: truth_set.len(),
                    claims: top.right.len() + top.wrong.len(),
                    matched: top.right.len(),
                    recalled: Some(top.found.len()),
                },
            );
            let child = row(&format!("{kind}-child"));
            put(
                &format!("data-{kind}-child"),
                tier,
                Count {
                    claims: child.right.len() + child.wrong.len(),
                    matched: child.right.len(),
                    ..Count::default()
                },
            );
            for (level, r) in [(kind.to_string(), top), (format!("{kind}-child"), child)] {
                for why in Unjudged::ALL {
                    put(
                        &unjudged_metric(&level, why),
                        tier,
                        Count {
                            claims: r.unjudged(why).len(),
                            ..Count::default()
                        },
                    );
                }
            }
            // The recall over every level: a child found by its start.
            let mut found = top.found.clone();
            found.extend(
                answers
                    .children
                    .iter()
                    .filter(|(t, k, start, _)| t == tier && k == kind && truth_set.contains(start))
                    .map(|(_, _, start, _)| *start),
            );
            put(
                &format!("data-{kind}-recall"),
                tier,
                Count {
                    truth: truth_set.len(),
                    matched: found.len(),
                    ..Count::default()
                },
            );
        }

        // The class of each global of a class type, and of each element of
        // a class array.
        let truth_classes: BTreeSet<(u32, String)> = truth
            .data
            .gdata
            .iter()
            .filter(|d| matches!(d.kind.as_str(), "global-class" | "global-class-array"))
            .filter_map(|d| Some((d.rva, d.class.clone()?)))
            .collect();
        let claims: BTreeSet<(u32, String)> = answers
            .classes
            .iter()
            .filter(|(t, _, _)| t == tier)
            .map(|(_, rva, class)| (*rva, class.clone()))
            .collect();
        put("data-class-exact", tier, Count::of(&truth_classes, &claims));
        // Task K3e, design D3's falsifier: the polymorphic globals a dynamic
        // initializer constructs, and the ones S1 names (by a final store
        // or a constructor summary), right when the class is the truth's.
        let polymorphic = truth.vtable_classes();
        let dynamic: BTreeSet<u32> = truth.data.inits.iter().filter_map(|(_, g)| *g).collect();
        let s1_truth: BTreeSet<(u32, String)> = truth_classes
            .iter()
            .filter(|(rva, class)| dynamic.contains(rva) && polymorphic.contains(class.as_str()))
            .cloned()
            .collect();
        let s1_claims: BTreeSet<(u32, String)> = claims
            .iter()
            .filter(|(rva, _)| answers.s1.contains(&(tier.to_string(), *rva)))
            .cloned()
            .collect();
        put("data-s1-class", tier, Count::of(&s1_truth, &s1_claims));
        let at_least = claims
            .iter()
            .filter(|(rva, claimed)| {
                truth_classes.iter().any(|(r, class)| {
                    r == rva && (class == claimed || derives_from(truth, class, claimed))
                })
            })
            .count();
        put(
            "data-class-atleast",
            tier,
            Count {
                truth: truth_classes.len(),
                claims: claims.len(),
                matched: at_least,
                recalled: None,
            },
        );

        // Widths (task K3e: the access width, not the declared type's; task
        // K3e-R1: judged where the truth covers them). The truth of
        // `data-width` is the plain globals, pointers and pointer tables the
        // code accesses (with no measure of the accesses, all of them).
        let width_truth = truth
            .data
            .gdata
            .iter()
            .filter(|d| matches!(d.kind.as_str(), "global" | "pointer" | "pointer-table"))
            .filter(|d| d.width.is_some_and(|w| w > 0))
            .map(|d| d.rva)
            .collect::<BTreeSet<u32>>()
            .into_iter()
            .filter(|rva| answers.access.as_ref().is_none_or(|a| a.contains_key(rva)))
            .count();
        for (level, metric, truth_n) in [
            ("width", "data-width", width_truth),
            ("width-child", "data-width-child", 0),
        ] {
            let r = widths
                .get(&(level.to_string(), (*tier).to_string()))
                .unwrap_or(&blank);
            put(
                metric,
                tier,
                Count {
                    truth: truth_n,
                    claims: r.right.len() + r.wrong.len(),
                    matched: r.right.len(),
                    recalled: (truth_n > 0).then_some(r.found.len()),
                },
            );
            for why in Unjudged::ALL {
                put(
                    &unjudged_metric(level, why),
                    tier,
                    Count {
                        claims: r.unjudged(why).len(),
                        ..Count::default()
                    },
                );
            }
        }

        // The CRT tables and the TLS callbacks, on their bounds.
        for (metric, tls) in [("crt-bounds", false), ("tls-bounds", true)] {
            let truth_bounds: BTreeSet<(char, u32, u32)> = truth
                .data
                .crt
                .iter()
                .filter(|(group, _)| (**group == 'l') == tls)
                .map(|(group, (a, z))| (*group, *a, *z))
                .collect();
            let claims: BTreeSet<(char, u32, u32)> = answers
                .crt
                .iter()
                .filter(|(t, group, _, _)| t == tier && (*group == 'l') == tls)
                .map(|(_, group, a, z)| (*group, *a, *z))
                .collect();
            put(metric, tier, Count::of(&truth_bounds, &claims));
        }

        // The `atexit` entries: every destructor and explicit registration,
        // and (task K3e-R1) the CRT's own.
        let truth_atexit: BTreeSet<u32> = truth.data.atexits.iter().map(|(f, _, _)| *f).collect();
        let claims: BTreeSet<u32> = answers
            .atexit
            .iter()
            .filter(|(t, _)| t == tier)
            .map(|(_, f)| *f)
            .collect();
        put("atexit-entries", tier, Count::of(&truth_atexit, &claims));
    }
    s
}

// ── Task K3f: the string scope and the widths ──────────────────────────────

/// The bucket of string literals outside the string metric's scope: the
/// literals the image does not reference (no instruction names one, no
/// relocated word points at one), most of them a static CRT's.
pub const STRING_OUTSIDE_SCOPE: &str = "data-string-outside-the-scope";

/// `items` with the string truth cut to the literals the image references
/// (`answers.string_reach`), and how many it left outside the scope. A
/// literal no code and no pointer reaches is not one the data map is asked
/// to find (VectRE sign-off item 3: unreferenced strings are omitted).
pub fn string_scope(
    mut items: BTreeMap<&'static str, BTreeSet<u32>>,
    answers: &DataAnswers,
) -> (BTreeMap<&'static str, BTreeSet<u32>>, usize) {
    let Some(reach) = &answers.string_reach else {
        return (items, 0);
    };
    let mut outside = 0;
    if let Some(strings) = items.get_mut("string") {
        let before = strings.len();
        strings.retain(|rva| reach.contains(rva));
        outside = before - strings.len();
    }
    (items, outside)
}

/// The RVAs `image` references, computed from the binary by the eval
/// itself rather than by the reader it judges: every address a straight
/// decode of each executable section names through a RIP-relative or an
/// absolute memory operand or an immediate, and every relocated word's
/// value, where it lies inside the image.
pub fn image_references(image: &PeImage) -> BTreeSet<u32> {
    use iced_x86::{Decoder, DecoderOptions, OpKind, Register};
    use rdex::pe_relocations::{IMAGE_REL_BASED_DIR64, IMAGE_REL_BASED_HIGHLOW, relocation_blocks};
    let base = image.base();
    let size = image.size_of_image();
    let rva = |va: u64| {
        va.checked_sub(base)
            .filter(|r| *r < size)
            .and_then(|r| u32::try_from(r).ok())
    };
    let mut out = BTreeSet::new();
    let bitness = if image.is_64_bit() { 64 } else { 32 };
    for section in image.sections() {
        if section.characteristics & 0x2000_0000 == 0 {
            continue;
        }
        let len = section.raw_size.min(section.mapped_size) as usize;
        let start = section.rva as usize;
        let Some(bytes) = image.image().get(start..start + len) else {
            continue;
        };
        let mut decoder =
            Decoder::with_ip(bitness, &bytes, base + start as u64, DecoderOptions::NONE);
        for instruction in &mut decoder {
            if instruction.is_invalid() {
                continue;
            }
            if instruction.is_ip_rel_memory_operand() {
                out.extend(rva(instruction.ip_rel_memory_address()));
            } else if instruction.memory_base() == Register::None
                && instruction.memory_displ_size() >= 4
            {
                out.extend(rva(instruction.memory_displacement64()));
            }
            for i in 0..instruction.op_count() {
                let value = match instruction.op_kind(i) {
                    OpKind::Immediate64 => instruction.immediate64(),
                    OpKind::Immediate32to64 => instruction.immediate32to64() as u64,
                    OpKind::Immediate32 => u64::from(instruction.immediate32()),
                    _ => continue,
                };
                out.extend(rva(value));
            }
        }
    }
    // The table itself: a load at the preferred base applies none.
    let blocks = relocation_blocks(image).map(|(b, _)| b).unwrap_or_default();
    for block in &blocks {
        for &(kind, offset) in &block.entries {
            let at = block.page_rva.wrapping_add(u32::from(offset)) as usize;
            let value = match kind {
                IMAGE_REL_BASED_DIR64 => image.image().read_u64(at),
                IMAGE_REL_BASED_HIGHLOW => image.image().read_u32(at).map(u64::from),
                _ => None,
            };
            out.extend(value.and_then(rva));
        }
    }
    out
}

/// The RVAs `image`'s code takes the address of, computed from the binary by
/// the eval itself (task K3h): a straight decode of each executable
/// section, keeping the address a `lea` names through a fixed operand
/// (RIP-relative, or absolute with no base and no index), the immediate a
/// `push` or a `mov` hands on, and any immediate a base relocation covers.
/// A load, a store or a call through an address takes nothing.
pub fn image_address_takings(image: &PeImage) -> BTreeSet<u32> {
    use iced_x86::{Decoder, DecoderOptions, Instruction, Mnemonic, OpKind};
    use rdex::pe_relocations::{IMAGE_REL_BASED_DIR64, IMAGE_REL_BASED_HIGHLOW, relocation_blocks};
    let base = image.base();
    let size = image.size_of_image();
    let rva = |va: u64| {
        va.checked_sub(base)
            .filter(|r| *r < size)
            .and_then(|r| u32::try_from(r).ok())
    };
    let relocated: BTreeSet<u32> = relocation_blocks(image)
        .map(|(b, _)| b)
        .unwrap_or_default()
        .iter()
        .flat_map(|block| {
            block
                .entries
                .iter()
                .filter(|(kind, _)| {
                    matches!(*kind, IMAGE_REL_BASED_DIR64 | IMAGE_REL_BASED_HIGHLOW)
                })
                .map(|(_, offset)| block.page_rva.wrapping_add(u32::from(*offset)))
        })
        .collect();
    let mut out = BTreeSet::new();
    let bitness = if image.is_64_bit() { 64 } else { 32 };
    for section in image.sections() {
        if section.characteristics & 0x2000_0000 == 0 {
            continue;
        }
        let len = section.raw_size.min(section.mapped_size) as usize;
        let start = section.rva as usize;
        let Some(bytes) = image.image().get(start..start + len) else {
            continue;
        };
        let mut decoder =
            Decoder::with_ip(bitness, &bytes, base + start as u64, DecoderOptions::NONE);
        let mut instruction = Instruction::default();
        while decoder.can_decode() {
            decoder.decode_out(&mut instruction);
            if instruction.is_invalid() {
                continue;
            }
            if instruction.mnemonic() == Mnemonic::Lea {
                out.extend(fixed_memory_address(&instruction).and_then(rva));
                continue;
            }
            let handed_on = matches!(instruction.mnemonic(), Mnemonic::Push | Mnemonic::Mov);
            let immediate_relocated = {
                let offsets = decoder.get_constant_offsets(&instruction);
                offsets.has_immediate()
                    && rva(instruction.ip() + offsets.immediate_offset() as u64)
                        .is_some_and(|at| relocated.contains(&at))
            };
            if !handed_on && !immediate_relocated {
                continue;
            }
            for i in 0..instruction.op_count() {
                let value = match instruction.op_kind(i) {
                    OpKind::Immediate64 => instruction.immediate64(),
                    OpKind::Immediate32to64 => instruction.immediate32to64() as u64,
                    OpKind::Immediate32 => u64::from(instruction.immediate32()),
                    _ => continue,
                };
                out.extend(rva(value));
            }
        }
    }
    out
}

/// The fixed address an instruction's memory operand names, the one rule
/// both of the eval's own measures ([`image_access_widths`],
/// [`image_address_takings`]) use: a RIP-relative operand, or an absolute
/// one with **no base and no index**. `[reg + disp]` and `[reg*s + disp]`
/// name no fixed address even when `disp` is an address of the image: the
/// latter is an array access based at `disp` (its width the element's, its
/// scale a stride), which element unknown, never a scalar access at `disp`
/// (task K3h; rdex's code scan holds the same rule).
pub fn fixed_memory_address(instruction: &iced_x86::Instruction) -> Option<u64> {
    use iced_x86::Register;
    if instruction.is_ip_rel_memory_operand() {
        Some(instruction.ip_rel_memory_address())
    } else if instruction.memory_base() == Register::None
        && instruction.memory_index() == Register::None
        && instruction.memory_displ_size() >= 4
    {
        Some(instruction.memory_displacement64())
    } else {
        None
    }
}

/// Whether an access of `len` bytes at `offset` into a scalar of `width`
/// bytes is one of the scalar's aligned halves, the one split-access rule
/// the eval judges widths by (task K3h-d). On x86 an `__int64` or any other
/// 8-byte scalar is read and written as two dwords, the second at `+4`
/// (`mov eax, [__isa_inverted]` / `mov edx, [__isa_inverted+4]`): such an
/// access is consistent with the scalar, not a claim against its type. Only
/// an exact half at an offset aligned to it, inside the scalar: a byte of a
/// dword, or a dword across the middle of a qword, is not one.
pub fn is_aligned_half_of_scalar(width: u64, offset: u64, len: u64) -> bool {
    width >= 2
        && width.is_multiple_of(2)
        && len == width / 2
        && offset.is_multiple_of(len)
        && offset + len <= width
}

/// The width the code accesses each address of `image` at, measured by the
/// eval itself rather than by the reader it judges (task K3e): a straight
/// decode of every executable section, each memory operand at a fixed
/// address ([`fixed_memory_address`]) that is not a `lea` tallied at its
/// size; the summary is the width accessed most often, the wider on a tie.
pub fn image_access_widths(image: &PeImage) -> BTreeMap<u32, u64> {
    use iced_x86::{Decoder, DecoderOptions, Mnemonic};
    let base = image.base();
    let size = image.size_of_image();
    let rva = |va: u64| {
        va.checked_sub(base)
            .filter(|r| *r < size)
            .and_then(|r| u32::try_from(r).ok())
    };
    let mut tally: BTreeMap<u32, BTreeMap<u64, u64>> = BTreeMap::new();
    let bitness = if image.is_64_bit() { 64 } else { 32 };
    for section in image.sections() {
        if section.characteristics & 0x2000_0000 == 0 {
            continue;
        }
        let len = section.raw_size.min(section.mapped_size) as usize;
        let start = section.rva as usize;
        let Some(bytes) = image.image().get(start..start + len) else {
            continue;
        };
        let mut decoder =
            Decoder::with_ip(bitness, &bytes, base + start as u64, DecoderOptions::NONE);
        for instruction in &mut decoder {
            if instruction.is_invalid() || instruction.mnemonic() == Mnemonic::Lea {
                continue;
            }
            let Some(address) = fixed_memory_address(&instruction) else {
                continue;
            };
            let width = instruction.memory_size().size() as u64;
            if width == 0 {
                continue;
            }
            if let Some(at) = rva(address) {
                *tally.entry(at).or_default().entry(width).or_default() += 1;
            }
        }
    }
    tally
        .into_iter()
        .filter_map(|(at, widths)| {
            widths
                .into_iter()
                .max_by_key(|(width, count)| (*count, *width))
                .map(|(width, _)| (at, width))
        })
        .collect()
}

/// One field of a class layout: (offset, width, whether its type is a
/// pointer).
type Field = (u64, u64, bool);

/// The layout the truth gives a class: `(offset, width, pointer)` of its
/// vfptr, its own fields and its non-virtual bases' (recursively, at their
/// offsets), `pointer` where the field's type is one (task K3e-R1), and
/// whether that is the whole of it; `None` where the truth gives no layout
/// at all (no `class` record). A class with a virtual base is laid out in
/// part (task K3h): its own fields, its vfptr, its non-virtual bases and
/// the vbptr each direct virtual base record places, but not the virtual
/// bases themselves, whose offset the truth does not fix.
fn layout(truth: &Truth, class: &str, ptr: u64, depth: usize) -> Option<(Vec<Field>, bool)> {
    if depth > 16 || !truth.classes.contains_key(class) {
        return None;
    }
    let mut whole = true;
    let mut out = Vec::new();
    if truth.vfptrs.contains_key(class) {
        out.push((0, ptr, true));
    }
    for (c, offset, width) in &truth.fields {
        if c == class {
            let pointer = truth.pointer_fields.contains(&(c.clone(), *offset));
            out.push((*offset, *width, pointer));
        }
    }
    for ((derived, base, virtual_), offset) in &truth.bases {
        if derived != class {
            continue;
        }
        if *virtual_ {
            whole = false;
            if let Some((vbptr, _)) = truth.vbases.get(&(derived.clone(), base.clone()))
                && let Ok(vbptr) = u64::try_from(*vbptr)
            {
                out.push((vbptr, ptr, true));
            }
            continue;
        }
        let Some(offset) = offset.and_then(|o| u64::try_from(o).ok()) else {
            whole = false;
            continue;
        };
        match layout(truth, base, ptr, depth + 1) {
            Some((fields, base_whole)) => {
                whole &= base_whole;
                out.extend(fields.into_iter().map(|(o, w, p)| (offset + o, w, p)));
            }
            None => whole = false,
        }
    }
    Some((out, whole))
}

/// The `gdata` kinds whose type is a pointer or an array of pointers: a
/// pointer claim inside one, at an element's start, agrees with the PDB's
/// type (a CRT table's slots and brackets are function pointers, a
/// vftable an array of them).
const POINTER_TYPED: &[&str] = &[
    "pointer",
    "pointer-table",
    "vtable",
    "crt-entry",
    "crt-bracket",
];

/// Where an item of a claimed kind lies against the truth's types
/// ([`placement`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Placement {
    /// Inside a truth item, at a place its type allows.
    Fits,
    /// Inside a truth item whose type the truth gives no field layout
    /// (task K3h): nothing it states says what lies at the place, so a
    /// claim there is neither confirmed nor contradicted.
    LayoutUnknown,
    /// Inside no truth item at a place its type allows, and inside none
    /// whose layout is unknown.
    No,
}

/// How deep [`place_in`] follows nested aggregates: deeper is unknown.
pub const MAX_PLACE_DEPTH: u32 = 32;
/// The members [`place_in`] looks at for one claim, charged before each: a
/// ceiling on a hostile truth's layout graph (a member is looked at once
/// per aggregate the claim's place descends through).
pub const MAX_PLACE_WORK: u32 = 1 << 16;

/// A claim, as [`place_in`] fits it to a layout.
#[derive(Debug, Clone, Copy)]
struct Claim {
    /// Its extent in bytes.
    len: u64,
    /// Whether it is a pointer: it fits only a member of a pointer type,
    /// pointer-wide.
    pointer: bool,
    /// An accessed width (`unknown`), which fits at a member's start
    /// whatever its extent (a vector load is wider than the type).
    any_extent: bool,
    /// The image's pointer width.
    ptr: u64,
}

/// Where a claim at offset `at` of an aggregate laid out as `key` lies
/// (task K3h): [`Placement::Fits`] at the start of a scalar member (or an
/// array's element) of its extent, of a pointer type for a pointer; at an
/// aggregate member's or a whole array's start for a claim of the member's
/// extent (not a pointer); or anywhere a nested aggregate (a member, a
/// base, an array's element) fits it. [`Placement::LayoutUnknown`] where
/// the place descends into an aggregate the truth does not lay out (past
/// [`MAX_PLACE_DEPTH`] or [`MAX_PLACE_WORK`] too), or lies in no member of
/// an aggregate with a virtual base (whose place the type does not fix).
/// [`Placement::No`] otherwise: padding, or a member of another type or
/// extent.
fn place_in(
    truth: &Truth,
    key: &str,
    at: u64,
    claim: &Claim,
    depth: u32,
    budget: &mut u32,
) -> Placement {
    let Some(layout) = truth.data.layouts.get(key) else {
        return Placement::LayoutUnknown;
    };
    if depth > MAX_PLACE_DEPTH {
        return Placement::LayoutUnknown;
    }
    let exact = |width: u64| claim.any_extent || claim.len == width;
    let mut unknown = false;
    let mut in_a_member = false;
    for m in &layout.members {
        let Some(left) = budget.checked_sub(1) else {
            return Placement::LayoutUnknown;
        };
        *budget = left;
        let Some(extent) = m.size.checked_mul(m.count.unwrap_or(1)) else {
            unknown = true;
            continue;
        };
        let Some(rel) = at.checked_sub(m.offset).filter(|rel| *rel < extent.max(1)) else {
            continue;
        };
        in_a_member = true;
        // The member as a whole: an aggregate or an array at its start.
        if rel == 0 && !claim.pointer && (m.class.is_some() || m.count.is_some()) && exact(extent) {
            return Placement::Fits;
        }
        if m.size == 0 {
            unknown = true;
            continue;
        }
        let in_element = rel % m.size;
        match &m.class {
            Some(class) => match place_in(truth, class, in_element, claim, depth + 1, budget) {
                Placement::Fits => return Placement::Fits,
                Placement::LayoutUnknown => unknown = true,
                Placement::No => {}
            },
            None => {
                if in_element == 0
                    && exact(m.size)
                    && (!claim.pointer || (m.ptr && m.size == claim.ptr))
                {
                    return Placement::Fits;
                }
            }
        }
    }
    if unknown || (!in_a_member && layout.vbases > 0) {
        Placement::LayoutUnknown
    } else {
        Placement::No
    }
}

/// Where an item of `kind` at `[start, end)` lies inside an item of the
/// truth (task K3e; K3e-R1: a pointer only where the PDB's type is one):
/// [`Placement::Fits`] inside a class global or a class array whose class
/// the truth lays out, at a field's offset (a pointer at a field of a
/// pointer type); inside an array or a pointer table, at an element's
/// start (a pointer in an array of pointers); inside a scalar, at its
/// start (a pointer in a pointer); inside a CRT table or a vftable, at a
/// slot; an import slot. At a field, an element or a scalar, an item of a
/// kind other than an accessed width (`unknown`) must also be as long as
/// it (task K3e-R1: a claim of another extent contradicts the type).
///
/// Task K3h: inside an item whose type the truth gives no field layout —
/// a class or class array with no layout to lay it out, the part of a class
/// with a virtual base past the fields the truth places (the virtual base's
/// offset is not fixed), a class-typed global whose class the PDB names no
/// key for — the place is [`Placement::LayoutUnknown`] unless another item
/// fits it. Until K3h such a claim counted right by non-contradiction
/// alone. A global whose truth names its layout (`layout=`) is judged by
/// [`place_in`] against the `layout`/`member` records, nested aggregates
/// and arrays of them included; a truth written before them falls back to
/// the class records, which lay out the classes with a vftable only.
pub fn placement(truth: &Truth, start: u32, end: u32, kind: &str) -> Placement {
    let ptr: u64 = if truth.machine == "x64" { 8 } else { 4 };
    let pointer = kind == "pointer";
    let exact = |width: u64| kind == "unknown" || u64::from(end.saturating_sub(start)) == width;
    let inside = |at: u32, size: u64| {
        u64::from(at) <= u64::from(start) && u64::from(end) <= u64::from(at) + size
    };
    let mut unknown = false;
    let mut budget = MAX_PLACE_WORK;
    for d in &truth.data.gdata {
        if d.size == 0 || !inside(d.rva, d.size) {
            continue;
        }
        let offset = u64::from(start - d.rva);
        // Task K3h: an aggregate global the truth lays out (`layout=`), of
        // any kind (a class, a class array, a header structure the CRT
        // defines), is judged by its layout, its nested aggregates and
        // arrays included.
        if let Some(key) = &d.layout {
            let element = match d.count {
                Some(count) if count > 0 => d.size / count,
                _ => d.size,
            };
            if element == 0 {
                unknown = true;
                continue;
            }
            let claim = Claim {
                len: u64::from(end.saturating_sub(start)),
                pointer,
                any_extent: kind == "unknown",
                ptr,
            };
            match place_in(truth, key, offset % element, &claim, 0, &mut budget) {
                Placement::Fits => return Placement::Fits,
                Placement::LayoutUnknown => unknown = true,
                Placement::No => {}
            }
            continue;
        }
        let fits = match (d.kind.as_str(), &d.class) {
            ("global-class" | "global-class-array", Some(class)) => {
                let element = match (d.kind.as_str(), d.count) {
                    ("global-class-array", Some(count)) if count > 0 => d.size / count,
                    _ => d.size,
                };
                match layout(truth, class, ptr, 0) {
                    Some((fields, whole)) if element > 0 => {
                        let at = offset % element;
                        let fits = fields.iter().any(|(o, w, p)| {
                            *o == at && exact(*w) && (!pointer || (*p && *w == ptr))
                        });
                        // Past the part the truth lays out (a virtual
                        // base), nothing it states judges the place; a
                        // place inside a field it does lay out is judged.
                        let in_a_field = fields.iter().any(|(o, w, _)| *o <= at && at < o + w);
                        unknown |= !fits && !whole && !in_a_field;
                        fits
                    }
                    _ => {
                        unknown = true;
                        false
                    }
                }
            }
            _ => {
                let pointer_typed = POINTER_TYPED.contains(&d.kind.as_str());
                match d.width.filter(|w| *w > 0) {
                    Some(width) if d.count.is_some() || d.kind == "pointer-table" => {
                        offset % width == 0
                            && exact(width)
                            && (!pointer || (pointer_typed && width == ptr))
                    }
                    Some(width) => {
                        (offset == 0
                            && exact(width)
                            && (!pointer || (pointer_typed && width == ptr)))
                            || (kind == "unknown"
                                && d.kind == "global"
                                && is_aligned_half_of_scalar(
                                    width,
                                    offset,
                                    u64::from(end.saturating_sub(start)),
                                ))
                    }
                    None => {
                        unknown = true;
                        false
                    }
                }
            }
        };
        if fits {
            return Placement::Fits;
        }
    }
    for (a, z) in truth.data.crt.values() {
        if inside(*a, u64::from(z.saturating_sub(*a)) + ptr) && u64::from(start - a) % ptr == 0 {
            return Placement::Fits;
        }
    }
    for v in &truth.vtables {
        let size = u64::from(v.slots.max(1)) * ptr;
        if inside(v.rva, size) && u64::from(start - v.rva) % ptr == 0 {
            return Placement::Fits;
        }
    }
    if truth.data.imports.contains(&start) {
        Placement::Fits
    } else if unknown {
        Placement::LayoutUnknown
    } else {
        Placement::No
    }
}

/// Whether an item of `kind` at `[start, end)` lies inside an item of the
/// truth at a place its type allows ([`placement`] is
/// [`Placement::Fits`]).
pub fn contained(truth: &Truth, start: u32, end: u32, kind: &str) -> bool {
    placement(truth, start, end, kind) == Placement::Fits
}

/// Why the truth leaves a claim unjudged (task K3h): each reason is
/// counted, capped and printed apart.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Unjudged {
    /// No truth record covers the claim's address (task K3e-R1).
    NoRecord,
    /// A truth record covers the address, but the type of the item holding
    /// it has no field layout in the truth ([`Placement::LayoutUnknown`]).
    LayoutUnknown,
}

impl Unjudged {
    /// Every reason, in the report's order.
    pub const ALL: [Unjudged; 2] = [Unjudged::NoRecord, Unjudged::LayoutUnknown];

    /// The reason's short key, as the report and the scores spell it.
    pub fn key(self) -> &'static str {
        match self {
            Unjudged::NoRecord => "no-record",
            Unjudged::LayoutUnknown => "layout-unknown",
        }
    }

    /// The reason in words.
    pub fn reason(self) -> &'static str {
        match self {
            Unjudged::NoRecord => "no truth record covers it",
            Unjudged::LayoutUnknown => "layout unknown",
        }
    }
}

/// How the truth judges one data claim (task K3e-R1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Judgment {
    /// The truth covers the claim's address and agrees with it.
    Right,
    /// The truth covers the claim's address and contradicts it: another
    /// kind states its start, or the type of the item holding it puts no
    /// item of the claim's kind (or extent) there.
    Wrong,
    /// The truth neither confirms nor contradicts the claim, for the
    /// reason given: the claim is neither right nor wrong.
    Unjudged(Unjudged),
}

/// Whether some truth record covers `at`, and whether every record that
/// does is a public of no scored kind at its own start (a name with no
/// type: it states that an item starts there and nothing about it).
///
/// The span of each record: a `gdata` its type's size (a size of 0 spans
/// no byte: the compiler's nameless label on a switch table names an
/// address, not bytes); a `pubdata` the byte it names (it states no size);
/// a CRT table its brackets and every slot between; a string literal its
/// bytes (one where the name states no count); an import slot one word; a
/// vftable its slots.
pub fn covers(truth: &Truth, at: u32) -> (bool, bool) {
    let ptr: u64 = if truth.machine == "x64" { 8 } else { 4 };
    let a = u64::from(at);
    let spans = |start: u32, size: u64| u64::from(start) <= a && a < u64::from(start) + size;
    let typed = truth.data.gdata.iter().any(|d| spans(d.rva, d.size))
        || truth
            .data
            .crt
            .values()
            .any(|(first, last)| spans(*first, u64::from(last.saturating_sub(*first)) + ptr))
        || truth.data.strings.iter().any(|s| {
            let bytes = truth.data.string_bytes.get(s).copied().unwrap_or(1).max(1);
            spans(*s, bytes)
        })
        || truth.data.imports.iter().any(|i| spans(*i, ptr))
        || truth
            .vtables
            .iter()
            .any(|v| spans(v.rva, u64::from(v.slots.max(1)) * ptr));
    let named = truth.data.pubdata.iter().any(|(rva, _, _)| *rva == at);
    if typed {
        return (true, false);
    }
    let kindless = truth
        .data
        .pubdata
        .iter()
        .filter(|(rva, _, _)| *rva == at)
        .all(|(_, _, kind)| !DATA_KINDS.contains(&kind.as_str()));
    (named, named && kindless)
}

/// The truth's judgment of a claim of `kind` at `[start, end)` (task
/// K3e-R1): right where the truth has an item of the kind at `start`;
/// unjudged where no truth record covers `start`; wrong where a record
/// covers it and contradicts it (another scored kind starts there, except
/// under a pointer, which the type at its place judges; or the item
/// holding it has a type that puts no such item there, `contained`);
/// right otherwise. `items` is the truth's items by kind, every literal
/// included.
pub fn judge(
    truth: &Truth,
    items: &BTreeMap<&'static str, BTreeSet<u32>>,
    kind: &str,
    start: u32,
    end: u32,
) -> Judgment {
    if items.get(kind).is_some_and(|s| s.contains(&start)) {
        return Judgment::Right;
    }
    let (covered, kindless) = covers(truth, start);
    if !covered {
        return Judgment::Unjudged(Unjudged::NoRecord);
    }
    // A pointer is one word: the type at its place judges it, at an
    // aggregate's start as at its other elements (the first slot of an
    // array of pointers is a pointer as much as the second).
    if kind != "pointer"
        && items
            .iter()
            .any(|(k, starts)| *k != kind && starts.contains(&start))
    {
        return Judgment::Wrong;
    }
    if kindless {
        return Judgment::Right;
    }
    match placement(truth, start, end, kind) {
        Placement::Fits => Judgment::Right,
        Placement::LayoutUnknown => Judgment::Unjudged(Unjudged::LayoutUnknown),
        Placement::No => Judgment::Wrong,
    }
}

/// Whether the truth's `base` records make `class` derive from `base`,
/// directly or not.
fn derives_from(truth: &Truth, class: &str, base: &str) -> bool {
    let mut frontier = vec![class.to_string()];
    let mut seen = BTreeSet::new();
    while let Some(c) = frontier.pop() {
        if !seen.insert(c.clone()) {
            continue;
        }
        for (derived, b, _) in truth.bases.keys() {
            if *derived == c {
                if b == base {
                    return true;
                }
                frontier.push(b.clone());
            }
        }
    }
    false
}

/// The claims of each tier over every data item kind: the tier
/// distribution the K3 design asks to be printed, so a map that pushes
/// everything to `candidate` shows it.
pub fn data_tier_distribution(answers: &DataAnswers) -> BTreeMap<String, usize> {
    let mut out: BTreeMap<String, usize> = DATA_TIERS
        .iter()
        .map(|t| ((*t).to_string(), 0usize))
        .collect();
    for (tier, _, _) in &answers.items {
        *out.entry(tier.clone()).or_default() += 1;
    }
    out
}

/// Today's answer to "which functions can slot `slot` of an object of static
/// class `class` hold": that slot of every vftable `source` binds to the
/// class or to a class RTTI says derives from it. Over-approximate by
/// construction — it takes every vftable of each class, not only the one
/// for the static class's subobject.
fn slot_query(answers: &Answers, source: Source, class: &str, slot: u32) -> BTreeSet<u32> {
    let classes = derived_closure(&answers.edges, class);
    let mut set = BTreeSet::new();
    let Some(bindings) = answers.bindings.get(&source) else {
        return set;
    };
    for (vt, bound) in bindings {
        if !classes.contains(bound) {
            continue;
        }
        match source {
            Source::Rtti => set.extend(
                answers
                    .slots
                    .range((*vt, slot, 0)..=(*vt, slot, u32::MAX))
                    .map(|(_, _, target)| *target),
            ),
            Source::Export => {
                if let Some(target) = answers
                    .export_slots
                    .get(vt)
                    .and_then(|w| w.get(slot as usize))
                {
                    set.insert(*target);
                }
            }
            Source::Com | Source::Rttiless => {}
        }
    }
    set
}

/// Where a call site's static type comes from, for [`score_resolve`] (task
/// P4, the three input modes of the facade's measurement, and the untyped
/// reference).
#[derive(Debug, Clone, Copy)]
pub enum TypeMode<'a> {
    /// rdex's own call-site dataflow: none exists yet, so nothing is
    /// answered and the row says so (`resolve+rdex-type`).
    Rdex,
    /// A `site_types.csv` handed in from outside — VectRE's, from its
    /// dataflow (`resolve+vectre-type`).
    Vectre(&'a SiteTypes),
    /// The truth's own static types, read off the witness source: the upper
    /// bound a perfect dataflow reaches (`resolve+truth-type`).
    Truth(&'a SiteTypes),
    /// No static type: `Receiver::Unknown` with this limit
    /// (`resolve+untyped`), the floor.
    Untyped(usize),
}

impl TypeMode<'_> {
    /// The source column of the metrics.
    pub fn source(&self) -> &'static str {
        match self {
            TypeMode::Rdex => "resolve+rdex-type",
            TypeMode::Vectre(_) => "resolve+vectre-type",
            TypeMode::Truth(_) => "resolve+truth-type",
            TypeMode::Untyped(_) => "resolve+untyped",
        }
    }
}

/// The virtual-call query (`VirtualCallIndex::resolve`) scored against the
/// truth's call sites, given each site's static type from `mode`:
///
/// * `vcall-contained` and `vcall-exact`: truth is the sites with an
///   indirect call and a slot, typed by the mode or not (a site the mode
///   leaves untyped is one it did not answer); a claim is a site answered
///   with a non-empty target set; matched as in [`TruthSite`].
/// * `vcall-setsize`: claims are the sites answered, matched the targets
///   summed (the mean set size is matched / claims).
/// * `vcall-closed`: truth is the same sites, claims the answered ones,
///   matched those answered `Closed`.
/// * `vcall-closed-wrong` (fix round 1, I4): truth is the same sites,
///   claims those answered `Closed`, matched those answered `Closed` whose
///   target set does **not** contain every true target. Every match is a
///   wrong fact; the figure must be 0.
///
/// The target set is
/// [`VirtualCallAnswer::targets_after_construction`]: the targets a call on
/// a constructed object reaches (the witness's sites run outside
/// constructors and destructors), `_purecall`, imports and abstract
/// classes' own vtables left out. A site's static type is its class key
/// (`Shape@cw@@`) handed in as the RTTI name `.?AV<key>`; the class
/// keyword does not enter the key, so `V` serves for a `struct` too.
///
/// [`VirtualCallAnswer::targets_after_construction`]: rdex::virtual_calls::VirtualCallAnswer::targets_after_construction
pub fn score_resolve(truth: &Truth, answers: &Answers, mode: TypeMode<'_>) -> Scores {
    let mut s = Scores::new();
    let source = mode.source();
    let (mut exact, mut contained, mut size, mut closed, mut closed_wrong) = (
        Count::default(),
        Count::default(),
        Count::default(),
        Count::default(),
        Count::default(),
    );
    let program = truth.program();
    for site in truth.sites.iter().filter(|s| s.call.is_some()) {
        let Some(slot) = site.slot else { continue };
        let receiver = match mode {
            TypeMode::Rdex => None,
            TypeMode::Vectre(types) | TypeMode::Truth(types) => {
                let keys = types.keys_of(program, &site.id);
                match keys.len() {
                    0 => None,
                    1 => Some(Receiver::Class(ClassKey::RttiName(format!(
                        ".?AV{}",
                        keys[0]
                    )))),
                    _ => Some(Receiver::OneOf(
                        keys.iter()
                            .map(|k| ClassKey::RttiName(format!(".?AV{k}")))
                            .collect(),
                    )),
                }
            }
            TypeMode::Untyped(limit) => Some(Receiver::Unknown { limit }),
        };
        // The site counts in the denominator whatever the mode: a mode that
        // cannot type it has not answered it.
        exact.truth += 1;
        contained.truth += 1;
        closed.truth += 1;
        closed_wrong.truth += 1;
        let (Some(receiver), Some(index)) = (receiver, answers.index.as_ref()) else {
            continue;
        };
        let answer = index.resolve(&VirtualCallQuery::new(
            receiver,
            SlotRef::Primary { index: slot },
        ));
        let set: BTreeSet<u32> = answer
            .targets_after_construction()
            .into_iter()
            .filter_map(|t| u32::try_from(t.wrapping_sub(answers.image_base)).ok())
            .collect();
        closed.claims += 1;
        closed.matched += usize::from(answer.completeness.is_closed());
        if answer.completeness.is_closed() {
            closed_wrong.claims += 1;
            closed_wrong.matched += usize::from(!site.contained_in(&set));
        }
        if set.is_empty() {
            continue;
        }
        exact.claims += 1;
        contained.claims += 1;
        size.claims += 1;
        size.matched += set.len();
        exact.matched += usize::from(site.exactly(&set));
        contained.matched += usize::from(site.contained_in(&set));
    }
    for (metric, count) in [
        ("vcall-exact", exact),
        ("vcall-contained", contained),
        ("vcall-setsize", size),
        ("vcall-closed", closed),
        ("vcall-closed-wrong", closed_wrong),
    ] {
        s.insert((metric.to_string(), source.to_string()), count);
    }
    s
}

/// Up to `n` claims outside the truth and truths outside the claims, per
/// metric with a claim, for reading a precision or recall below 100% back
/// to its cause.
pub fn differences(truth: &Truth, answers: &Answers, n: usize) -> Vec<String> {
    fn diff<T: Ord + std::fmt::Debug>(
        out: &mut Vec<String>,
        what: &str,
        truth: &BTreeSet<T>,
        claims: &BTreeSet<T>,
        n: usize,
    ) {
        for c in claims.difference(truth).take(n) {
            out.push(format!("{what}: claimed, not true: {c:?}"));
        }
        for t in truth.difference(claims).take(n) {
            out.push(format!("{what}: true, not claimed: {t:?}"));
        }
    }
    let mut out = Vec::new();
    let universe = truth.vtable_classes();
    let truth_vt: BTreeSet<u32> = truth.vtables.iter().map(|v| v.rva).collect();
    if let Some(claims) = answers.vtables.get(&Source::Rtti) {
        diff(&mut out, "vtables/rtti", &truth_vt, claims, n);
    }
    let truth_edges: BTreeSet<(String, String, bool)> = truth
        .bases
        .keys()
        .filter(|(d, _, _)| universe.contains(d.as_str()))
        .cloned()
        .collect();
    let claims: BTreeSet<(String, String, bool)> = answers
        .edges
        .keys()
        .filter(|(d, _, _)| universe.contains(d.as_str()))
        .cloned()
        .collect();
    diff(&mut out, "edges/rtti", &truth_edges, &claims, n);
    diff(&mut out, "slots/rtti", &truth.slots, &answers.slots, n);
    diff(
        &mut out,
        "slots/rttiless",
        &truth.slots,
        &answers.rttiless_slots,
        n,
    );
    let truth_bind: BTreeSet<(u32, String)> = truth
        .vtables
        .iter()
        .map(|v| (v.rva, v.class.clone()))
        .collect();
    diff(
        &mut out,
        "binding/rttiless",
        &truth_bind,
        &rttiless_bindings(truth, answers),
        n,
    );
    let truth_offsets = truth_subobject_offsets(truth);
    let known: BTreeSet<u32> = truth_offsets.iter().map(|(rva, _)| *rva).collect();
    let claims: BTreeSet<(u32, i64)> = answers
        .subobject_offsets
        .iter()
        .filter(|(rva, _)| known.contains(rva))
        .copied()
        .collect();
    diff(
        &mut out,
        "subobject-offsets/rttiless",
        &truth_offsets,
        &claims,
        n,
    );
    out
}

/// The RTTI coverage of the truth: vftables with a `??_R4` locator, and
/// classes with at least one such vftable, over all of each.
pub fn rtti_coverage(truth: &Truth) -> ((usize, usize), (usize, usize)) {
    let vt = (
        truth.vtables.iter().filter(|v| v.rtti).count(),
        truth.vtables.len(),
    );
    let mut classes: BTreeMap<&str, bool> = BTreeMap::new();
    for v in &truth.vtables {
        *classes.entry(v.class.as_str()).or_default() |= v.rtti;
    }
    let cl = (classes.values().filter(|r| **r).count(), classes.len());
    (vt, cl)
}

/// `scores` as the replay's text: one line per metric, sorted.
pub fn render(label: &str, scores: &Scores) -> String {
    let mut out = String::new();
    for ((metric, source), c) in scores {
        let _ = writeln!(
            out,
            "{label}\t{metric}\t{source}\ttruth={}\tclaims={}\tmatched={}",
            c.truth, c.claims, c.matched
        );
    }
    out
}

// ── Task K3h: the data metric's floors ─────────────────────────────────────

/// Whether a metric of an image with a data truth is held in the replay by
/// floors rather than by its exact figures (task K3h): every data metric
/// that judges the map (the item kinds at each level, the figures, the
/// unjudged and the out-of-reach rows). The literals outside the string
/// scope are a count of the truth, held exactly.
pub fn is_floored(metric: &str) -> bool {
    metric != STRING_OUTSIDE_SCOPE
        && (metric.starts_with("data-")
            || DATA_FIGURES.contains(&metric)
            || metric.starts_with("unjudged ")
            || metric.starts_with("reach "))
}

/// One floor on a data metric's row (task K3h).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Floor {
    /// `precision=100`: no claim is wrong.
    PrecisionAll,
    /// `precision>=m/c`: right claims over judged claims at least `m/c`
    /// (no claim at all meets it).
    PrecisionAtLeast(usize, usize),
    /// `recall>=f/t`: the truth's items found over the truth's items at
    /// least `f/t`.
    RecallAtLeast(usize, usize),
    /// `claims<=n`: at most `n` claims (an unjudged or out-of-reach row).
    ClaimsAtMost(usize),
}

impl Floor {
    fn text(self) -> String {
        match self {
            Floor::PrecisionAll => "precision=100".to_string(),
            Floor::PrecisionAtLeast(m, c) => format!("precision>={m}/{c}"),
            Floor::RecallAtLeast(f, t) => format!("recall>={f}/{t}"),
            Floor::ClaimsAtMost(n) => format!("claims<={n}"),
        }
    }

    fn parse(text: &str) -> Result<Floor, String> {
        let ratio = |r: &str| -> Result<(usize, usize), String> {
            let (a, b) = r
                .split_once('/')
                .ok_or_else(|| format!("not a ratio: {r}"))?;
            Ok((
                a.parse().map_err(|_| format!("not a count: {a}"))?,
                b.parse().map_err(|_| format!("not a count: {b}"))?,
            ))
        };
        if text == "precision=100" {
            Ok(Floor::PrecisionAll)
        } else if let Some(r) = text.strip_prefix("precision>=") {
            ratio(r).map(|(m, c)| Floor::PrecisionAtLeast(m, c))
        } else if let Some(r) = text.strip_prefix("recall>=") {
            ratio(r).map(|(f, t)| Floor::RecallAtLeast(f, t))
        } else if let Some(n) = text.strip_prefix("claims<=") {
            n.parse()
                .map(Floor::ClaimsAtMost)
                .map_err(|_| format!("not a count: {n}"))
        } else {
            Err(format!("not a floor: {text}"))
        }
    }

    /// Whether `c` meets the floor.
    fn holds(self, c: &Count) -> bool {
        let at_least = |a: usize, b: usize, x: usize, y: usize| {
            (a as u128) * (y as u128) >= (x as u128) * (b as u128)
        };
        match self {
            Floor::PrecisionAll => c.matched == c.claims,
            // matched / claims >= m / n
            Floor::PrecisionAtLeast(m, n) => c.claims == 0 || at_least(c.matched, c.claims, m, n),
            Floor::RecallAtLeast(f, t) => at_least(c.found(), c.truth, f, t),
            Floor::ClaimsAtMost(n) => c.claims <= n,
        }
    }
}

/// What a floored row holds: its precision (strictly, at 100% on the
/// proven and inferred tiers, for an item kind), its recall, both, or its
/// claim count (a ceiling).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Held {
    Precision { strict: bool },
    Recall,
    Both { strict: bool },
    Ceiling,
}

/// Every floored row of the data metric, by metric (the tiers are
/// [`DATA_TIERS`]): each item kind at the top level (precision and
/// recall), below it (precision) and at any level (recall); each figure
/// (precision and recall, at the measured value); each unjudged reason
/// and out-of-reach category (a ceiling).
fn floor_grid() -> Vec<(String, Held)> {
    let mut out = Vec::new();
    for kind in DATA_KINDS {
        out.push((format!("data-{kind}"), Held::Both { strict: true }));
        out.push((
            format!("data-{kind}-child"),
            Held::Precision { strict: true },
        ));
        out.push((format!("data-{kind}-recall"), Held::Recall));
    }
    for figure in DATA_FIGURES {
        out.push(((*figure).to_string(), Held::Both { strict: false }));
    }
    for level in unjudged_rows() {
        for why in Unjudged::ALL {
            out.push((unjudged_metric(&level, why), Held::Ceiling));
        }
    }
    for kind in DATA_KINDS {
        for reach in Reach::ALL {
            out.push((reach_metric(kind, reach), Held::Ceiling));
        }
    }
    out
}

/// The floors measured `scores` set (task K3h, the K3 design's "oracle and
/// its floors"), per (metric, tier), only where one binds:
///
/// * precision: 100% on the proven and inferred tiers of every item kind
///   at both levels, whatever was measured (a wrong claim there fails the
///   replay, and re-recording cannot lower it); at least the measured
///   value on the candidate tier and for the figures (100% where that is
///   what was measured), none where nothing was claimed;
/// * recall: at least the measured value, where something was found;
/// * the unjudged and out-of-reach rows: at most the measured claims, and
///   a row with none is held to 0 without a line.
pub fn floors(scores: &Scores) -> Vec<(String, String, Vec<Floor>)> {
    let mut out = Vec::new();
    for (metric, held) in floor_grid() {
        for tier in DATA_TIERS {
            let c = scores
                .get(&(metric.clone(), (*tier).to_string()))
                .copied()
                .unwrap_or_default();
            let mut held_here = Vec::new();
            if let Held::Precision { strict } | Held::Both { strict } = held {
                let kept = *tier != "candidate" && (strict || c.matched == c.claims);
                if kept {
                    held_here.push(Floor::PrecisionAll);
                } else if c.claims > 0 {
                    held_here.push(Floor::PrecisionAtLeast(c.matched, c.claims));
                }
            }
            if matches!(held, Held::Recall | Held::Both { .. }) && c.truth > 0 && c.found() > 0 {
                held_here.push(Floor::RecallAtLeast(c.found(), c.truth));
            }
            if held == Held::Ceiling && c.claims > 0 {
                held_here.push(Floor::ClaimsAtMost(c.claims));
            }
            if !held_here.is_empty() {
                out.push((metric.clone(), (*tier).to_string(), held_here));
            }
        }
    }
    out
}

/// The floor lines of one image: `<label>\tfloor\t<metric>\t<tier>\t<floor>…`.
pub fn floor_lines(label: &str, scores: &Scores) -> String {
    let mut out = String::new();
    for (metric, tier, held) in floors(scores) {
        let held: Vec<String> = held.into_iter().map(Floor::text).collect();
        let _ = writeln!(out, "{label}\tfloor\t{metric}\t{tier}\t{}", held.join("\t"));
    }
    out
}

/// The floors of `label` among `lines` (a replay file's lines), by
/// (metric, tier).
pub fn parse_floors(
    label: &str,
    lines: &[&str],
) -> Result<BTreeMap<(String, String), Vec<Floor>>, String> {
    let mut out = BTreeMap::new();
    let prefix = format!("{label}\tfloor\t");
    for line in lines {
        let Some(rest) = line.strip_prefix(&prefix) else {
            continue;
        };
        let fields: Vec<&str> = rest.split('\t').collect();
        let [metric, tier, held @ ..] = fields.as_slice() else {
            return Err(format!("a floor line without a metric and a tier: {line}"));
        };
        let held = held
            .iter()
            .map(|f| Floor::parse(f))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("{e}: {line}"))?;
        if out
            .insert((metric.to_string(), tier.to_string()), held)
            .is_some()
        {
            return Err(format!("a row floored twice: {line}"));
        }
    }
    Ok(out)
}

/// Every way `scores` falls below `held` (task K3h): a floor not met, an
/// unjudged or out-of-reach row with claims and no ceiling (held to 0), a
/// floored metric no row of the grid names, a floor naming no row of it.
pub fn check_floors(
    label: &str,
    scores: &Scores,
    held: &BTreeMap<(String, String), Vec<Floor>>,
) -> Vec<String> {
    let mut red = Vec::new();
    let grid = floor_grid();
    for (metric, kind) in &grid {
        for tier in DATA_TIERS {
            let key = (metric.clone(), (*tier).to_string());
            let c = scores.get(&key).copied().unwrap_or_default();
            let measured = format!(
                "truth={} claims={} matched={} found={}",
                c.truth,
                c.claims,
                c.matched,
                c.found()
            );
            match held.get(&key) {
                Some(floors) => {
                    for floor in floors {
                        if !floor.holds(&c) {
                            red.push(format!(
                                "{label} {metric} {tier}: {measured}, below its floor {}",
                                floor.text()
                            ));
                        }
                    }
                }
                None if *kind == Held::Ceiling && c.claims > 0 => red.push(format!(
                    "{label} {metric} {tier}: {measured}, above its ceiling of 0 (no floor line)"
                )),
                None => {}
            }
        }
    }
    for (metric, tier) in scores.keys() {
        if is_floored(metric) && !grid.iter().any(|(m, _)| m == metric) {
            red.push(format!(
                "{label} {metric} {tier}: a data metric no floor holds"
            ));
        }
    }
    for (metric, tier) in held.keys() {
        if !grid.iter().any(|(m, _)| m == metric) || !DATA_TIERS.contains(&tier.as_str()) {
            red.push(format!(
                "{label} {metric} {tier}: a floor on no data metric row"
            ));
        }
    }
    red
}

/// `scores` without the floored metrics: what the replay holds exactly.
pub fn exact_scores(scores: &Scores) -> Scores {
    scores
        .iter()
        .filter(|((metric, _), _)| !is_floored(metric))
        .map(|(k, v)| (k.clone(), *v))
        .collect()
}

/// (vtable rva, subobject offset) for each `??_7` vftable of the truth whose
/// offset the truth states: `??_7X@@6B@` is X's primary table, at 0;
/// `??_7X@@6B<base>@` serves X's direct non-virtual base `<base>`, at the
/// offset the `base` record gives. A base spelled with a back-reference, an
/// indirect base or a virtual one is left out: nothing here resolves it.
pub fn truth_subobject_offsets(truth: &Truth) -> BTreeSet<(u32, i64)> {
    let mut out = BTreeSet::new();
    for v in &truth.vtables {
        let Some(rest) = v.symbol.strip_prefix("??_7") else {
            continue;
        };
        let Some(at) = rest.find("@@6B") else {
            continue;
        };
        let base = &rest[at + 4..];
        if base == "@" {
            out.insert((v.rva, 0));
            continue;
        }
        let Some(base) = base.strip_suffix('@') else {
            continue;
        };
        if base.chars().any(|c| c.is_ascii_digit()) {
            continue;
        }
        if let Some(Some(offset)) = truth.bases.get(&(v.class.clone(), base.to_string(), false)) {
            out.insert((v.rva, *offset));
        }
    }
    out
}

/// `Answers::rttiless_named` in the truth's terms: a class named by its
/// display name, spelled as the truth's key where the truth knows the name.
pub fn rttiless_bindings(truth: &Truth, answers: &Answers) -> BTreeSet<(u32, String)> {
    let by_name: BTreeMap<String, &String> = truth
        .classes
        .iter()
        .map(|(key, (name, _))| (squeeze(name), key))
        .collect();
    answers
        .rttiless_named
        .iter()
        .map(|(rva, name)| {
            (
                *rva,
                by_name
                    .get(name)
                    .map_or_else(|| name.clone(), |k| (*k).clone()),
            )
        })
        .collect()
}
