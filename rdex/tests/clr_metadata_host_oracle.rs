//! The .NET metadata reader held to the host's own — wave 6 task 12.
//!
//! # The reference, exactly
//!
//! `System.Reflection.Metadata` (SRM), the metadata reader the .NET runtime
//! and Roslyn are built on, from this host's shared framework
//! (`Microsoft.NETCore.App`, the newest version installed; the printout names
//! it). It is called by `tests/clr_fixture/src/srm_dump.cs`, compiled at test
//! time by the Framework `csc.exe` and run by `dotnet` — see
//! `clr_fixture/mod.rs` for why that route (the host has the runtime and no
//! SDK). SRM is asked, per assembly:
//!
//! * `GetTableRowCount`, `GetTableRowSize` and `GetTableMetadataOffset` for
//!   **every** table `0x00..0x2C` — the row-count vector and the column
//!   widths it implies, compared number for number (a width one byte off is
//!   a row size and every later offset off);
//! * `GetHeapSize` and `GetHeapMetadataOffset` for the four heaps, and
//!   `MetadataVersion`;
//! * the table stream's `Sorted` mask and stream kind (`#~` or `#-`), which
//!   SRM reads and does not expose — the helper takes them from its private
//!   `_sortedTables` and `_metadataStreamKind` by reflection, named in
//!   `srm_dump.cs` — and its `Valid` mask, which SRM does not keep, read by
//!   the helper's own parse of the metadata block SRM located;
//! * every row of `Module`, `TypeRef`, `TypeDef` (with `GetDeclaringType`),
//!   `Field`, `MethodDef`, `Param`, `GenericParam`, `MemberRef`,
//!   `CustomAttribute`, `Assembly`, `AssemblyRef`: every token, flag word,
//!   name and blob byte;
//! * `GetMethodBody` for each IL body, **per method**: code size, max stack,
//!   local signature, init-locals, exception sections, and the body's
//!   `Size` (header and code) where there are no sections — or `refused`
//!   for that one body when SRM throws, as rdex's `IlBodyError` is per
//!   method (fix round 1, review I2);
//! * the CLR header's entry point.
//!
//! One rule of printing, both sides: a nil token prints `00000000`
//! whatever its table (`srm_dump.cs`'s `Tok` prints a nil handle so, and
//! rdex keeps a nil coded index's tag in the `Token` it returns).
//!
//! rdex's answer is written in the same line format and the two are
//! compared **as multisets of lines, per kind, per assembly** — every row,
//! not a sample. The printout gives, per kind and per table, how many lines
//! agreed and how many each side had alone; the assertion is that neither
//! side has any line alone, anywhere. Besides, rdex's own
//! `heap_bytes.strings` — which the `heap` line cannot compare, see
//! [`srm_trimmed_strings_size`] — is held to the `#Strings` stream header's
//! size as `clr_fixture::try_locate` reads it through `object` (review M4).
//!
//! # Hostile copies (fix round 1)
//!
//! `clr_fixture::hostile_copies` adds to the fixture's population a copy
//! per finding of the review: a coded index whose row does not fit 24
//! bits (both refuse, **each by the reason named** — a pair of refusals is
//! never counted as agreement on its own), three unreadable IL bodies (both
//! read the image and refuse the one body), `#-` for `#~`, a method marked
//! native, a nil and a non-`StandAloneSig` local signature, a name at and
//! one past the trimmed end of `#Strings`, and nil coded indexes with tags;
//! and (fix round 1b) an unterminated last name, fat headers of 16 and 8
//! bytes, and a body past its section's `VirtualSize`.
//! Each copy that both read carries a witness — the SRM line its mutation
//! exists to produce — so a mutation that missed cannot pass as agreement.
//!
//! # Three divergences measured and aligned (fix round 1b)
//!
//! Fix round 1 named three places where rdex, reading SRM's code, looked
//! stricter than SRM. Each is now a hostile copy in this population, and
//! each was **measured** through this oracle's helper (and, for the two
//! body cases, by running the copy on the .NET Framework 4.8 runtime):
//!
//! * `#Strings` ending in a non-zero byte, its last name unterminated: SRM
//!   reads the name to the heap's end (`WriteLineAAAA`); so does rdex now.
//! * a fat header stating 16 or 8 bytes: SRM refuses the body (it does not,
//!   as fix round 1 guessed, ignore the size); the runtime throws
//!   `InvalidProgramException` (16) and `BadImageFormatException` (8). rdex
//!   refuses the one body (`FatHeaderNotTwelveBytes`).
//! * a body running past its section's `VirtualSize` inside
//!   `SizeOfRawData`: SRM refuses the body, and the runtime throws
//!   `BadImageFormatException` calling it — although the Windows loader maps
//!   those bytes from the file (`LoadLibraryExW` as an image resource read
//!   `0A-00-2A` there). rdex refuses the one body (`PastVirtualSize`).
//!
//! # The one divergence this reader keeps, measured and pinned
//!
//! A section whose `VirtualSize` is **0** occupies its raw data for the
//! Windows loader and for `PeImage::load`, and does not exist for SRM,
//! whose `GetContainingSectionIndex` reads `VirtualSize` alone. Measured
//! (fix round 2, `r2-text-virtual-size-zero.exe`: `.text`'s `VirtualSize`
//! set to 0): SRM answers **`native`** — it cannot find the CLI header, so
//! the image has no metadata to it — while rdex reads the image whole.
//! rdex keeps the loader's answer, because reading a file the loader runs
//! is what this reader is for, and a zero `VirtualSize` is what several
//! linkers write for an object-file-style section. The copy is in the
//! population with `Expect::Divergence`, so the pair is pinned: if either
//! side's answer ever changes, the oracle says so.
//!
//! # The population
//!
//! The fixture's four variants (`clr_fixture::Variant`), then every `.dll`
//! and `.exe` directly under the Framework64 `v4.0.30319` directory and
//! every `.dll` of the newest `Microsoft.NETCore.App` and
//! `Microsoft.WindowsDesktop.App` shared frameworks: the managed ones are
//! compared, the native ones must be native to both readers (SRM:
//! `PEReader.HasMetadata` false; rdex: `read_managed_image` answers
//! `Ok(None)`), and an assembly one reader refuses must be refused by the
//! other.
//!
//! # Signatures (task R9 slice T1)
//!
//! `rdex::clr_metadata::sig` decodes a signature blob to a tree; SRM's
//! `SignatureDecoder` is its reference, through the helper's
//! `--signatures` and `--blobs` modes. Both sides write one text form
//! (`srm_dump.cs`'s `SigText`, [`render_type`] here): a primitive by SRM's
//! `PrimitiveTypeCode` name, tokens as eight hex digits, every constructor,
//! custom modifier, array shape, generic argument, header byte, generic
//! count and required-parameter count spelled out, and the bytes left
//! after the signature (`rest=`). Four legs, every signature line for line
//! and nothing on either side alone:
//!
//! * the fixture's four builds and `src/signatures.cs` (one member per
//!   shape C# 5 writes: `volatile`'s `modreq`, pointers, general arrays,
//!   `__arglist` and its call site's `SENTINEL`, `TypedReference`, nested
//!   generic instantiations);
//! * every managed assembly the host ships (the population below);
//! * both pinned winmd files of the R9 metadata store, opened through
//!   `win32_metadata::open`, under `RDEX_REQUIRE_WIN32_METADATA_ORACLE`;
//! * blobs from their bytes alone: every header byte and every element-type
//!   byte in place, each compressed width's edges, the token rules, the
//!   sentinel's places, both ceilings at their last accepted value and one
//!   past, every prefix of the short cases, and 20,000 generated blobs a
//!   quarter of them damaged.
//!
//! rdex is stricter than SRM in four named places, each pinned by
//! hand-written blobs that must diverge exactly so, and no generated blob
//! may reach any of them:
//! * a type token whose row does not fit 24 bits (SRM ORs the high bits into
//!   the table byte and reads TypeRef and TypeSpec row 0x1000001 as row 1 —
//!   measured, and witnesses below);
//! * a type nested past `MAX_CLR_SIG_DEPTH`;
//! * a list longer than `MAX_CLR_SIG_PARAMS`;
//! * a blob longer than `MAX_CLR_SIG_BYTES` (SRM has none of the three
//!   ceilings).
//!
//! Where SRM is looser than ECMA-335 (an element type in more than one byte,
//! an array of rank 0 or with more sizes or bounds than its rank), both
//! readers print the same text, and rdex marks the place in
//! `Decoded::non_canonical`: named hand cases are checked marked, canonical
//! ones unmarked, and every signature of the three compiled populations is
//! asserted canonical.
//!
//! `RDEX_REQUIRE_CLR_ORACLE=1` turns every skip — no `csc.exe`, no `dotnet`
//! — into a failure by name; `cargo xtask gate` sets it.

mod clr_fixture;
mod win32_metadata;

/// This file's strict-mode variable — one gate for the task's two files, as
/// `RDEX_REQUIRE_APISET_ORACLE` is for its two.
const REQUIRE_CLR_ORACLE: &str = "RDEX_REQUIRE_CLR_ORACLE";

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io::BufRead;
use std::path::{Path, PathBuf};

use clr_fixture::Variant;
use rdex::clr_metadata::{IlBodyError, ManagedImage, Token, read_managed_image};

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// `srm_dump.cs`'s `Esc`, over UTF-16 code units as C# iterates them — a
/// C0 control is one unit either way, so iterating `char`s is the same.
fn esc(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\x{:02x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

/// A token as `srm_dump.cs`'s `Tok` prints one: a nil token of any table
/// is `00000000`.
fn tok(token: Option<Token>) -> String {
    format!("{:08X}", token.filter(|t| !t.is_nil()).map_or(0, |t| t.0))
}

/// What SRM's `GetHeapSize(HeapIndex.String)` reports for the `#Strings`
/// stream rdex located: SRM's `StringHeap` trims the heap's alignment
/// padding — every trailing zero byte but the last string's terminator
/// (`StringHeap.TrimEnd` in dotnet/runtime) — so its size is the offset of
/// the last non-zero byte plus two, not the stream header's size. The one
/// normalisation this oracle makes, named: it is applied to the bytes at
/// the offset and size **rdex** read from the stream header, found in the
/// file through `object` (not through rdex), so a wrong stream location or
/// size in rdex still disagrees.
fn srm_trimmed_strings_size(file: &[u8], image: &ManagedImage) -> Option<u32> {
    use object::pe::{ImageNtHeaders32, ImageNtHeaders64};
    use object::read::pe::PeFile;
    let header = rdex::read_clr_header(file).ok()??;
    // No `#Strings` stream: SRM's heap is empty, size 0 (task FUZZ: a fuzz
    // input that renamed the stream, which the oracle printed "unlocated").
    let Some(stream) = image.streams.iter().find(|s| s.name == "#Strings") else {
        return Some(0);
    };
    let rva = header.metadata.0.checked_add(stream.offset)?;
    let data = match object::read::pe::optional_header_magic(file).ok()? {
        object::pe::IMAGE_NT_OPTIONAL_HDR64_MAGIC => PeFile::<ImageNtHeaders64>::parse(file)
            .ok()?
            .section_table()
            .pe_data_at(file, rva)?,
        _ => PeFile::<ImageNtHeaders32>::parse(file)
            .ok()?
            .section_table()
            .pe_data_at(file, rva)?,
    };
    let heap = data.get(..stream.size as usize)?;
    match heap.iter().rposition(|&b| b != 0) {
        None => Some(if heap.is_empty() { 0 } else { 1 }),
        Some(last) if last + 1 == heap.len() => Some(heap.len() as u32),
        Some(last) => Some(last as u32 + 2),
    }
}

/// rdex's answer in `srm_dump.cs`'s line format; `strings_heap` is the
/// `#Strings` size as SRM measures it ([`srm_trimmed_strings_size`]).
fn rdex_lines(image: &ManagedImage, strings_heap: Option<u32>) -> Vec<String> {
    let mut lines = Vec::new();
    lines.push(format!("version\t{}", esc(&image.version)));
    lines.push(match (image.native_entry_point, image.entry_point) {
        (Some(rva), _) => format!("entry\t{rva:08X}\tnative"),
        (None, token) => format!("entry\t{}\ttoken", tok(token)),
    });
    for (number, table) in image.tables.iter().enumerate() {
        lines.push(format!(
            "table\t{number:02X}\t{}\t{}\t{}",
            table.rows, table.row_size, table.offset
        ));
    }
    lines.push(format!(
        "heap\tstrings\t{}",
        strings_heap.map_or("unlocated".to_string(), |n| n.to_string())
    ));
    lines.push(format!("heap\tus\t{}", image.heap_bytes.user_strings));
    lines.push(format!("heap\tguid\t{}", image.heap_bytes.guid));
    lines.push(format!("heap\tblob\t{}", image.heap_bytes.blob));
    for (kind, name) in [
        ("strings", "#Strings"),
        ("us", "#US"),
        ("guid", "#GUID"),
        ("blob", "#Blob"),
    ] {
        let offset = image
            .streams
            .iter()
            .find(|s| s.name == name && s.size != 0)
            .map_or("-".to_string(), |s| s.offset.to_string());
        lines.push(format!("heapoffset\t{kind}\t{offset}"));
    }
    lines.push(format!(
        "tables\t{:016X}\t{:016X}\t{}",
        image.valid,
        image.sorted,
        if image.uncompressed_tables {
            "Uncompressed"
        } else {
            "Compressed"
        }
    ));
    lines.push(format!(
        "module\t{}\t{}\t{}",
        image.module.generation,
        esc(&image.module.name),
        image.module.mvid.map_or("-".to_string(), |g| hex(&g))
    ));
    for r in &image.type_refs {
        lines.push(format!(
            "typeref\t{}\t{}\t{}\t{}",
            tok(Some(r.token)),
            tok(r.resolution_scope),
            esc(&r.namespace),
            esc(&r.name)
        ));
    }
    for ty in &image.types {
        lines.push(format!(
            "typedef\t{}\t{:08X}\t{}\t{}\t{}\t{}",
            tok(Some(ty.token)),
            ty.flags,
            esc(&ty.namespace),
            esc(&ty.name),
            tok(ty.extends),
            tok(ty.enclosing)
        ));
        for g in &ty.generic_params {
            lines.push(format!(
                "gparam\t{}\t{}\t{}\t{:04X}\t{}",
                tok(Some(g.token)),
                tok(Some(ty.token)),
                g.number,
                g.flags,
                esc(&g.name)
            ));
        }
        for f in &ty.fields {
            lines.push(format!(
                "field\t{}\t{}\t{:04X}\t{}\t{}",
                tok(Some(f.token)),
                tok(Some(ty.token)),
                f.flags,
                esc(&f.name),
                hex(&f.signature)
            ));
        }
        for m in &ty.methods {
            // An RVA past `i32::MAX` is one SRM's `GetRva` refuses (task
            // FUZZ): rdex keeps it as written and refuses its body, which
            // no section holds; printed as SRM answers it, with no body.
            let rva = m.rva.unwrap_or(0);
            let rva_refused = rva > i32::MAX as u32;
            lines.push(format!(
                "method\t{}\t{}\t{}\t{:04X}\t{:04X}\t{}\t{}",
                tok(Some(m.token)),
                tok(Some(ty.token)),
                if rva_refused {
                    "refused".to_string()
                } else {
                    format!("{rva:08X}")
                },
                m.impl_flags,
                m.flags,
                esc(&m.name),
                hex(&m.signature)
            ));
            match &m.il_body {
                Some(Err(IlBodyError::HeaderNotInFile)) if rva_refused => {}
                Some(Ok(b)) => lines.push(format!(
                    "body\t{}\t{},{},{},{},{},{}",
                    tok(Some(m.token)),
                    b.code_size,
                    b.max_stack,
                    tok(b.local_var_sig),
                    u8::from(b.init_locals),
                    u8::from(b.more_sections),
                    if b.more_sections {
                        "-".to_string()
                    } else {
                        b.len().to_string()
                    }
                )),
                Some(Err(_)) => lines.push(format!("body\t{}\trefused", tok(Some(m.token)))),
                None => {}
            }
            for g in &m.generic_params {
                lines.push(format!(
                    "gparam\t{}\t{}\t{}\t{:04X}\t{}",
                    tok(Some(g.token)),
                    tok(Some(m.token)),
                    g.number,
                    g.flags,
                    esc(&g.name)
                ));
            }
            for p in &m.params {
                lines.push(format!(
                    "param\t{}\t{}\t{:04X}\t{}\t{}",
                    tok(Some(p.token)),
                    tok(Some(m.token)),
                    p.flags,
                    p.sequence,
                    esc(&p.name)
                ));
            }
        }
    }
    for r in &image.member_refs {
        lines.push(format!(
            "memberref\t{}\t{}\t{}\t{}",
            tok(Some(r.token)),
            tok(Some(r.parent)),
            esc(&r.name),
            hex(&r.signature)
        ));
    }
    for a in &image.custom_attributes {
        lines.push(format!(
            "attribute\t{}\t{}\t{}\t{}",
            tok(Some(a.token)),
            tok(Some(a.parent)),
            tok(Some(a.constructor)),
            hex(&a.value)
        ));
    }
    if let Some(a) = &image.assembly {
        lines.push(format!(
            "assembly\t{}\t{}\t{:08X}\t{}\t{:08X}\t{}",
            esc(&a.name),
            a.version,
            a.flags,
            esc(&a.culture),
            a.hash_algorithm,
            hex(&a.public_key)
        ));
    }
    for r in &image.assembly_refs {
        lines.push(format!(
            "assemblyref\t{}\t{}\t{}\t{:08X}\t{}\t{}\t{}",
            tok(Some(r.token)),
            esc(&r.name),
            r.version,
            r.flags,
            esc(&r.culture),
            hex(&r.public_key_or_token),
            hex(&r.hash_value)
        ));
    }
    lines
}

/// One assembly's answer from either reader.
#[derive(Debug)]
enum Answer {
    Native,
    Refused(String),
    Lines(Vec<String>),
}

/// Per kind: lines both readers gave, and lines each gave alone.
#[derive(Debug, Default, Clone, Copy)]
struct Agreement {
    agreed: u64,
    srm_only: u64,
    rdex_only: u64,
}

/// How one assembly came out.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Outcome {
    /// Both read it; the lines either side had alone.
    Compared { alone: u64 },
    /// Native to both.
    Native,
    /// Both refused it, each for its reason.
    BothRefused { srm: String, rdex: String },
    /// One read it and the other did not: each side's answer as
    /// [`describe`] gives it.
    Mismatch {
        /// SRM's answer.
        srm: String,
        /// rdex's answer.
        rdex: String,
    },
}

#[derive(Debug, Default)]
struct Tally {
    /// Per assembly, how it came out.
    outcomes: BTreeMap<String, Outcome>,
    /// SRM's lines of the assemblies [`compare`] was asked to keep.
    kept: BTreeMap<String, Vec<String>>,
    /// Assemblies whose `heap_bytes.strings` equals the `#Strings` stream
    /// header's size read through `object` (review M4).
    strings_header_agreed: u64,
    /// Assemblies where that independent locator — `object`'s section
    /// table, which finds a section by `VirtualSize` as SRM does — cannot
    /// reach the metadata at all, so there is nothing to compare: the
    /// `VirtualSize == 0` divergence, and nothing else here (fix round 2).
    strings_header_unlocated: u64,
    files: u64,
    managed: u64,
    native: u64,
    both_refused: u64,
    kinds: BTreeMap<String, Agreement>,
    /// Per table number: row-count lines that agreed, and the rows they
    /// carried.
    tables: BTreeMap<String, (u64, u64)>,
    /// What disagreed, named — the first few per kind.
    disagreements: Vec<String>,
    disagreement_count: u64,
    /// The measured maxima the ceilings are held to.
    most_rows: (u64, String),
    longest_name: (usize, String),
    most_streams: (usize, String),
    deepest_nesting: (usize, String),
    most_heap_bytes: (u64, String),
    srm_version: String,
}

impl Tally {
    fn disagree(&mut self, what: String) {
        self.disagreement_count += 1;
        if self.disagreements.len() < disagreements_kept() {
            self.disagreements.push(what);
        }
    }
}

thread_local! {
    /// How many disagreements a tally keeps to print: the first 60, which
    /// is what a person reads. The fuzz batch leg classifies every one, so
    /// it raises this on its own thread (task FUZZ).
    static DISAGREEMENTS_KEPT: std::cell::Cell<usize> = const { std::cell::Cell::new(60) };
}

fn disagreements_kept() -> usize {
    DISAGREEMENTS_KEPT.with(std::cell::Cell::get)
}

fn kind_of(line: &str) -> &str {
    line.split('\t').next().unwrap_or("")
}

fn measure(tally: &mut Tally, path: &str, image: &ManagedImage) {
    let rows: u64 = image.tables.iter().map(|t| u64::from(t.rows)).sum();
    if rows > tally.most_rows.0 {
        tally.most_rows = (rows, path.to_string());
    }
    if image.streams.len() > tally.most_streams.0 {
        tally.most_streams = (image.streams.len(), path.to_string());
    }
    let mut copied: u64 = 0;
    let mut longest = 0usize;
    let mut name = |text: &str| {
        longest = longest.max(text.len());
        copied += text.len() as u64;
    };
    name(&image.module.name);
    for r in &image.type_refs {
        name(&r.name);
        name(&r.namespace);
    }
    for ty in &image.types {
        name(&ty.name);
        name(&ty.namespace);
        for f in &ty.fields {
            name(&f.name);
        }
        for m in &ty.methods {
            name(&m.name);
            for p in &m.params {
                name(&p.name);
            }
        }
    }
    for r in &image.member_refs {
        name(&r.name);
    }
    if longest > tally.longest_name.0 {
        tally.longest_name = (longest, path.to_string());
    }
    let blobs: u64 = image
        .types
        .iter()
        .flat_map(|t| t.methods.iter().map(|m| m.signature.len() as u64))
        .chain(
            image
                .types
                .iter()
                .flat_map(|t| t.fields.iter().map(|f| f.signature.len() as u64)),
        )
        .chain(image.member_refs.iter().map(|r| r.signature.len() as u64))
        .chain(image.custom_attributes.iter().map(|a| a.value.len() as u64))
        .sum();
    let total = copied + blobs;
    if total > tally.most_heap_bytes.0 {
        tally.most_heap_bytes = (total, path.to_string());
    }
    let mut depth_max = 0usize;
    for ty in &image.types {
        let mut depth = 0usize;
        let mut at = ty.enclosing;
        while let Some(outer) = at {
            depth += 1;
            at = image.type_def(outer).and_then(|t| t.enclosing);
            if depth > 1000 {
                break;
            }
        }
        depth_max = depth_max.max(depth);
    }
    if depth_max > tally.deepest_nesting.0 {
        tally.deepest_nesting = (depth_max, path.to_string());
    }
}

fn compare_one(tally: &mut Tally, path: &str, srm: Answer, keep: bool) {
    tally.files += 1;
    let bytes = std::fs::read(path).unwrap_or_else(|error| panic!("reading {path}: {error}"));
    let rdex = match read_managed_image(&bytes) {
        Ok(None) => Answer::Native,
        Ok(Some(image)) => {
            measure(tally, path, &image);
            // Review M4: rdex's own `#Strings` size, which the `heap` line
            // replaces with SRM's trimmed measure, held to the stream
            // header as read without rdex.
            let header = clr_fixture::try_locate(&bytes)
                .and_then(|at| at.streams.iter().find(|s| s.0 == "#Strings").map(|s| s.3));
            if header.is_none() {
                tally.strings_header_unlocated += 1;
            } else if header == Some(image.heap_bytes.strings) {
                tally.strings_header_agreed += 1;
            } else {
                tally.disagree(format!(
                    "{path}: rdex's heap_bytes.strings is {} and the #Strings stream header says {header:?}",
                    image.heap_bytes.strings
                ));
            }
            Answer::Lines(rdex_lines(&image, srm_trimmed_strings_size(&bytes, &image)))
        }
        Err(error) => Answer::Refused(format!("{} {error}", error.code())),
    };
    if keep && let Answer::Lines(lines) = &srm {
        tally.kept.insert(path.to_string(), lines.clone());
    }
    let before = tally.disagreement_count;
    match (srm, rdex) {
        (Answer::Native, Answer::Native) => {
            tally.native += 1;
            tally.outcomes.insert(path.to_string(), Outcome::Native);
        }
        (Answer::Refused(srm), Answer::Refused(rdex)) => {
            tally.both_refused += 1;
            tally
                .outcomes
                .insert(path.to_string(), Outcome::BothRefused { srm, rdex });
        }
        (Answer::Lines(srm), Answer::Lines(rdex)) => {
            tally.managed += 1;
            let mut counts: BTreeMap<&str, (i64, &str)> = BTreeMap::new();
            for line in &srm {
                counts.entry(line.as_str()).or_insert((0, kind_of(line))).0 += 1;
            }
            for line in &rdex {
                counts.entry(line.as_str()).or_insert((0, kind_of(line))).0 -= 1;
            }
            let mut agreed: BTreeMap<&str, u64> = BTreeMap::new();
            for line in &srm {
                *agreed.entry(kind_of(line)).or_default() += 1;
            }
            for (line, (count, kind)) in &counts {
                let entry = tally.kinds.entry(kind.to_string()).or_default();
                if *count > 0 {
                    entry.srm_only += *count as u64;
                    *agreed.entry(kind).or_default() -= *count as u64;
                    tally.disagree(format!("{path}: SRM only ({count}x): {line}"));
                } else if *count < 0 {
                    entry.rdex_only += (-*count) as u64;
                    tally.disagree(format!("{path}: rdex only ({}x): {line}", -count));
                }
            }
            for (kind, n) in agreed {
                tally.kinds.entry(kind.to_string()).or_default().agreed += n;
            }
            // Per table: the row-count lines both readers gave.
            for line in &srm {
                if kind_of(line) == "table" && counts.get(line.as_str()).is_some_and(|c| c.0 == 0) {
                    let mut parts = line.split('\t').skip(1);
                    let number = parts.next().unwrap_or("").to_string();
                    let rows: u64 = parts.next().and_then(|r| r.parse().ok()).unwrap_or(0);
                    let entry = tally.tables.entry(number).or_default();
                    entry.0 += 1;
                    entry.1 += rows;
                }
            }
            let alone = tally.disagreement_count - before;
            tally
                .outcomes
                .insert(path.to_string(), Outcome::Compared { alone });
        }
        (srm, rdex) => {
            let (srm, rdex) = (describe(&srm), describe(&rdex));
            tally.disagree(format!("{path}: SRM answered {srm} and rdex {rdex}"));
            tally
                .outcomes
                .insert(path.to_string(), Outcome::Mismatch { srm, rdex });
        }
    }
}

fn describe(answer: &Answer) -> String {
    match answer {
        Answer::Native => "native (no metadata)".to_string(),
        Answer::Refused(why) => format!("a refusal ({why})"),
        Answer::Lines(lines) => format!("{} lines", lines.len()),
    }
}

/// Run the helper over `paths` and compare each assembly as its section
/// streams in, keeping SRM's lines of the assemblies in `keep`.
fn compare(helper: &clr_fixture::Helper, paths: &[PathBuf], keep: &[PathBuf]) -> Tally {
    let keep: std::collections::BTreeSet<String> = keep
        .iter()
        .map(|p| p.to_string_lossy().into_owned())
        .collect();
    let out = helper.dump(paths);
    let file = std::fs::File::open(&out)
        .unwrap_or_else(|error| panic!("opening {}: {error}", out.display()));
    let mut tally = Tally::default();
    let mut current: Option<(String, Option<Answer>, Vec<String>)> = None;
    for line in std::io::BufReader::new(file).lines() {
        let line = line.unwrap_or_else(|error| panic!("reading the SRM dump: {error}"));
        if let Some(version) = line.strip_prefix("srm\t") {
            tally.srm_version = version.to_string();
        } else if let Some(path) = line.strip_prefix("file\t") {
            current = Some((path.to_string(), None, Vec::new()));
        } else if line == "end" {
            let (path, answer, lines) = current.take().expect("an `end` after a `file`");
            let answer = answer.unwrap_or(Answer::Lines(lines));
            let kept = keep.contains(&path);
            compare_one(&mut tally, &path, answer, kept);
        } else if let Some((_, answer, lines)) = current.as_mut() {
            if line == "native" {
                *answer = Some(Answer::Native);
            } else if let Some(why) = line.strip_prefix("refused\t") {
                *answer = Some(Answer::Refused(why.to_string()));
            } else {
                lines.push(line);
            }
        }
    }
    let _ = std::fs::remove_file(&out);
    assert_eq!(
        tally.files,
        paths.len() as u64,
        "the SRM dump covered {} of the {} assemblies asked for",
        tally.files,
        paths.len()
    );
    tally
}

fn report(title: &str, tally: &Tally) -> String {
    let mut out = format!(
        "\n{title} — reference: System.Reflection.Metadata {} (via srm_dump.cs)\n  assemblies: {} ({} managed and compared, {} native to both, {} refused by both)\n  per kind (agreed / SRM only / rdex only):\n",
        tally.srm_version, tally.files, tally.managed, tally.native, tally.both_refused
    );
    for (kind, a) in &tally.kinds {
        let _ = writeln!(
            out,
            "    {kind:<12} {:>9} / {} / {}",
            a.agreed, a.srm_only, a.rdex_only
        );
    }
    out.push_str(
        "  per table (assemblies whose row count, row size and offset agreed; rows they carry):\n",
    );
    for (number, (agreed, rows)) in &tally.tables {
        if *rows > 0 {
            let _ = writeln!(out, "    0x{number} {agreed:>5} assemblies {rows:>9} rows");
        }
    }
    let _ = writeln!(
        out,
        "  measured maxima: rows {} ({}), name {} bytes ({}), streams {} ({}), nesting {} ({}), heap bytes copied {} ({})",
        tally.most_rows.0,
        tally.most_rows.1,
        tally.longest_name.0,
        tally.longest_name.1,
        tally.most_streams.0,
        tally.most_streams.1,
        tally.deepest_nesting.0,
        tally.deepest_nesting.1,
        tally.most_heap_bytes.0,
        tally.most_heap_bytes.1
    );
    let _ = writeln!(
        out,
        "  rdex's #Strings size equal to the stream header's (read through object): {} assemblies, {} where object cannot locate the metadata",
        tally.strings_header_agreed, tally.strings_header_unlocated
    );
    let _ = writeln!(out, "  disagreements: {}", tally.disagreement_count);
    for line in &tally.disagreements {
        let _ = writeln!(out, "    {line}");
    }
    out
}

fn helper_or_skip() -> Option<clr_fixture::Helper> {
    match clr_fixture::build_helper() {
        Ok(helper) => Some(helper),
        Err(skip) => {
            skip.require(REQUIRE_CLR_ORACLE);
            None
        }
    }
}

fn agreed(tally: &Tally, kind: &str) -> u64 {
    tally.kinds.get(kind).map_or(0, |a| a.agreed)
}

#[test]
fn the_fixture_equals_the_hosts_reader_row_for_row() {
    let Some(helper) = helper_or_skip() else {
        return;
    };
    let mut paths = Vec::new();
    for variant in Variant::ALL {
        match clr_fixture::build(variant) {
            Ok(built) => paths.push(built.exe),
            Err(skip) => {
                skip.require(REQUIRE_CLR_ORACLE);
                return;
            }
        }
    }
    // And `Small` with two names an obfuscator would write (not UTF-8; a
    // control character): the two readers must decode them alike.
    let small = std::fs::read(&paths[0]).expect("the Small build");
    let large = std::fs::read(&paths[2]).expect("the Large build");
    let odd = paths[0].with_file_name("odd-names.exe");
    std::fs::write(&odd, clr_fixture::odd_names_fixture(&small))
        .unwrap_or_else(|error| panic!("writing {}: {error}", odd.display()));
    paths.push(odd);
    // The review's findings as bytes (fix round 1): each copy pinned to
    // what both readers must answer.
    let hostile = clr_fixture::hostile_copies(&small, &large);
    let mut hostile_paths = Vec::new();
    for copy in &hostile {
        let path = paths[0].with_file_name(copy.label);
        std::fs::write(&path, &copy.bytes)
            .unwrap_or_else(|error| panic!("writing {}: {error}", path.display()));
        hostile_paths.push(path.clone());
        paths.push(path);
    }
    let tally = compare(&helper, &paths, &hostile_paths);
    eprintln!(
        "{}",
        report(
            "the fixture's four variants, the odd-names copy and the hostile copies",
            &tally
        )
    );
    let mut refusals_expected = 0u64;
    let mut divergences_expected = 0u64;
    for (copy, path) in hostile.iter().zip(&hostile_paths) {
        let key = path.to_string_lossy().into_owned();
        let outcome = tally.outcomes.get(&key);
        match copy.expect {
            clr_fixture::Expect::Agree => {
                assert_eq!(
                    outcome,
                    Some(&Outcome::Compared { alone: 0 }),
                    "{}: both readers must read it and agree line for line",
                    copy.label
                );
                let lines = tally.kept.get(&key).expect("SRM's lines were kept");
                for pieces in &copy.witness {
                    assert!(
                        lines
                            .iter()
                            .any(|line| pieces.iter().all(|p| line.contains(p.as_str()))),
                        "{}: no SRM line contains {pieces:?}; the mutation missed what it exists to show",
                        copy.label
                    );
                }
            }
            clr_fixture::Expect::Divergence { rdex, srm } => {
                // A measured, chosen difference: it is a disagreement, and
                // it is pinned by what each side answers.
                divergences_expected += 1;
                match outcome {
                    Some(Outcome::Mismatch {
                        srm: srm_said,
                        rdex: rdex_said,
                    }) => {
                        assert!(
                            rdex_said.contains(rdex) && srm_said.contains(srm),
                            "{}: the measured divergence is SRM {srm:?} and rdex {rdex:?}; this run has SRM {srm_said:?} and rdex {rdex_said:?}",
                            copy.label
                        );
                    }
                    other => panic!(
                        "{}: the readers must differ as measured, and the outcome is {other:?}",
                        copy.label
                    ),
                }
            }
            clr_fixture::Expect::BothRefuse { rdex, srm } => {
                refusals_expected += 1;
                match outcome {
                    Some(Outcome::BothRefused {
                        srm: srm_said,
                        rdex: rdex_said,
                    }) => {
                        assert!(
                            rdex_said.starts_with(rdex),
                            "{}: rdex refused it, but as {rdex_said:?}, not {rdex:?}",
                            copy.label
                        );
                        assert!(
                            srm_said.starts_with(srm),
                            "{}: SRM refused it, but as {srm_said:?}, not {srm:?}",
                            copy.label
                        );
                    }
                    other => panic!(
                        "{}: both readers must refuse it, and the outcome is {other:?}",
                        copy.label
                    ),
                }
            }
        }
    }
    assert_eq!(
        tally.both_refused, refusals_expected,
        "only the hostile copies pinned as refused are refused by both"
    );
    assert_eq!(
        tally.managed,
        5 + hostile.len() as u64 - refusals_expected - divergences_expected,
        "every variant and every copy both read is a managed assembly"
    );
    assert_eq!(
        tally.strings_header_agreed, tally.managed,
        "rdex's #Strings size is the stream header's in every assembly it read"
    );
    assert_eq!(
        tally.strings_header_unlocated, divergences_expected,
        "only a pinned divergence hides the metadata from `object`'s section table"
    );
    assert_eq!(
        tally.disagreement_count, divergences_expected,
        "rdex and System.Reflection.Metadata disagree on the fixture beyond the divergences pinned above; the lines are above"
    );
    // Anti-vacuity: the four variants carry the filler's rows.
    let filler = (clr_fixture::LARGE_FILLER + clr_fixture::HUGE_FILLER) as u64;
    assert!(
        agreed(&tally, "typedef") >= filler,
        "{} typedef rows agreed, below the {filler} filler types",
        agreed(&tally, "typedef")
    );
    assert!(agreed(&tally, "method") >= 2 * filler);
    assert!(agreed(&tally, "attribute") >= filler);
}

/// The managed and native assemblies the host ships in the directories the
/// module doc names.
fn shipped_assemblies() -> Vec<PathBuf> {
    let mut paths = Vec::new();
    let mut add = |dir: &Path, extensions: &[&str]| {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        let mut found: Vec<PathBuf> = entries
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| p.is_file())
            .filter(|p| {
                p.extension()
                    .and_then(|e| e.to_str())
                    .is_some_and(|e| extensions.iter().any(|x| e.eq_ignore_ascii_case(x)))
            })
            .collect();
        found.sort();
        paths.extend(found);
    };
    let windir = std::env::var_os("WINDIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
    add(
        &windir.join(r"Microsoft.NET\Framework64\v4.0.30319"),
        &["dll", "exe"],
    );
    if let Ok(dotnet) = clr_fixture::find_dotnet() {
        add(&dotnet.framework, &["dll"]);
        let desktop = dotnet
            .framework
            .parent()
            .and_then(Path::parent)
            .map(|shared| {
                shared
                    .join("Microsoft.WindowsDesktop.App")
                    .join(&dotnet.version)
            });
        if let Some(desktop) = desktop {
            add(&desktop, &["dll"]);
        }
    }
    paths
}

#[test]
fn every_shipped_managed_assembly_equals_the_hosts_reader_row_for_row() {
    let Some(helper) = helper_or_skip() else {
        return;
    };
    let paths = shipped_assemblies();
    let tally = compare(&helper, &paths, &[]);
    eprintln!("{}", report("the host's shipped assemblies", &tally));
    assert_eq!(
        tally.disagreement_count, 0,
        "rdex and System.Reflection.Metadata disagree on a shipped assembly; the lines are above"
    );
    // Floors (2026-09-22, this host: Framework 4.8 and .NET 10.0.12): the
    // population did not quietly shrink to nothing.
    for (kind, floor) in [
        ("typedef", 50_000u64),
        ("method", 500_000),
        ("memberref", 100_000),
        ("attribute", 100_000),
    ] {
        assert!(
            agreed(&tally, kind) >= floor,
            "{} {kind} lines agreed, below the floor of {floor}: the population shrank",
            agreed(&tally, kind)
        );
    }
    assert!(tally.managed >= 300, "{} managed assemblies", tally.managed);
    assert_eq!(
        tally.strings_header_agreed, tally.managed,
        "rdex's #Strings size is the stream header's in every assembly it read"
    );
    assert_eq!(tally.strings_header_unlocated, 0);
}

// ===========================================================================
// Signatures (task R9 slice T1): rdex's decoder held to SRM's
// ===========================================================================

use rdex::clr_metadata::sig::{
    self, Decoded, FieldSig, MemberRefSig, MethodSig, Primitive, SigError, SigType,
};

/// A primitive by SRM's own `PrimitiveTypeCode` name, the one `SigText`
/// prints.
fn primitive_name(p: Primitive) -> &'static str {
    match p {
        Primitive::Void => "Void",
        Primitive::Boolean => "Boolean",
        Primitive::Char => "Char",
        Primitive::I1 => "SByte",
        Primitive::U1 => "Byte",
        Primitive::I2 => "Int16",
        Primitive::U2 => "UInt16",
        Primitive::I4 => "Int32",
        Primitive::U4 => "UInt32",
        Primitive::I8 => "Int64",
        Primitive::U8 => "UInt64",
        Primitive::R4 => "Single",
        Primitive::R8 => "Double",
        Primitive::String => "String",
        Primitive::TypedReference => "TypedReference",
        Primitive::I => "IntPtr",
        Primitive::U => "UIntPtr",
        Primitive::Object => "Object",
        other => panic!("a primitive the oracle does not render: {other:?}"),
    }
}

fn join(parts: impl IntoIterator<Item = String>) -> String {
    parts.into_iter().collect::<Vec<_>>().join(",")
}

/// rdex's tree in `srm_dump.cs`'s `SigText` form.
fn render_type(ty: &SigType) -> String {
    let token = |t: &Token| format!("{:08X}", t.0);
    match ty {
        SigType::Primitive(p) => primitive_name(*p).to_string(),
        SigType::Pointer(t) => format!("ptr({})", render_type(t)),
        SigType::ByRef(t) => format!("byref({})", render_type(t)),
        SigType::Pinned(t) => format!("pinned({})", render_type(t)),
        SigType::SzArray(t) => format!("szarray({})", render_type(t)),
        SigType::Array { element, shape } => format!(
            "array({};{};{};{})",
            render_type(element),
            shape.rank,
            join(shape.sizes.iter().map(u32::to_string)),
            join(shape.lower_bounds.iter().map(i32::to_string))
        ),
        SigType::FnPtr(m) => format!("fnptr({})", render_method(m)),
        SigType::Modified {
            required,
            modifier,
            ty,
        } => format!(
            "{}({};{})",
            if *required { "modreq" } else { "modopt" },
            token(modifier),
            render_type(ty)
        ),
        SigType::GenericInst { generic, args } => format!(
            "inst({};{})",
            render_type(generic),
            join(args.iter().map(render_type))
        ),
        SigType::Var(n) => format!("!{n}"),
        SigType::MVar(n) => format!("!!{n}"),
        SigType::Class(t) => format!("class({})", token(t)),
        SigType::ValueType(t) => format!("valuetype({})", token(t)),
        other => panic!("a type the oracle does not render: {other:?}"),
    }
}

fn render_method(m: &MethodSig) -> String {
    format!(
        "method({:02X};{};{};{};{})",
        m.header,
        m.generic_params,
        m.required_params,
        render_type(&m.ret),
        join(m.params.iter().map(render_type))
    )
}

fn render_field(f: &FieldSig) -> String {
    format!("field({:02X};{})", f.header, render_type(&f.ty))
}

fn render_member_ref(m: &MemberRefSig) -> String {
    match m {
        MemberRefSig::Method(m) => render_method(m),
        MemberRefSig::Field(f) => render_field(f),
        other => panic!("a MemberRef signature the oracle does not render: {other:?}"),
    }
}

/// One decoded blob as a line's tail, and the refusal when there is one.
fn rendered<T>(
    result: Result<Decoded<T>, SigError>,
    render: impl Fn(&T) -> String,
) -> (String, Option<SigError>) {
    match result {
        Ok(decoded) => (
            format!("{}\trest={}", render(&decoded.value), decoded.trailing),
            None,
        ),
        Err(error) => ("refused".to_string(), Some(error)),
    }
}

/// The levels and the longest list of a decoded type, counted as the
/// decoder counts them: one level per type read, a function pointer's
/// types one level below it.
#[derive(Debug, Default, Clone, Copy)]
struct Shape {
    depth: usize,
    list: usize,
}

impl Shape {
    fn max(self, other: Shape) -> Shape {
        Shape {
            depth: self.depth.max(other.depth),
            list: self.list.max(other.list),
        }
    }

    fn of_type(ty: &SigType) -> Shape {
        let (below, list) = match ty {
            SigType::Pointer(t) | SigType::ByRef(t) | SigType::Pinned(t) | SigType::SzArray(t) => {
                (Shape::of_type(t), 0)
            }
            SigType::Modified { ty, .. } => (Shape::of_type(ty), 0),
            SigType::Array { element, shape } => (
                Shape::of_type(element),
                shape.sizes.len().max(shape.lower_bounds.len()),
            ),
            SigType::GenericInst { generic, args } => (
                args.iter()
                    .map(Shape::of_type)
                    .fold(Shape::of_type(generic), Shape::max),
                args.len(),
            ),
            SigType::FnPtr(m) => (Shape::of_method(m), 0),
            _ => (Shape::default(), 0),
        };
        Shape {
            depth: below.depth + 1,
            list: below.list.max(list),
        }
    }

    fn of_method(m: &MethodSig) -> Shape {
        std::iter::once(&m.ret)
            .chain(&m.params)
            .map(Shape::of_type)
            .fold(
                Shape {
                    depth: 0,
                    list: m.params.len(),
                },
                Shape::max,
            )
    }
}

/// The measured maxima of a signature leg, over rdex's trees: the deepest
/// type and where, the longest list, the longest blob and where, and the
/// signatures `Decoded::non_canonical` or `trailing` marks.
#[derive(Debug, Default)]
struct Maxima {
    shape: Shape,
    deepest_in: String,
    bytes: usize,
    largest_in: String,
    non_canonical: u64,
}

impl Maxima {
    fn note<T>(
        &mut self,
        path: &str,
        blob: &[u8],
        result: &Result<Decoded<T>, SigError>,
        shape: impl Fn(&T) -> Shape,
    ) {
        if blob.len() > self.bytes {
            self.bytes = blob.len();
            self.largest_in = path.to_string();
        }
        let Ok(d) = result else { return };
        if !d.is_canonical() {
            self.non_canonical += 1;
        }
        let s = shape(&d.value);
        if s.depth > self.shape.depth {
            self.shape.depth = s.depth;
            self.deepest_in = path.to_string();
        }
        self.shape.list = self.shape.list.max(s.list);
    }
}

/// rdex's `--signatures` answer for one file, noting what it measured in
/// `maxima`.
fn rdex_signature_lines(bytes: &[u8], maxima: &mut Maxima, path: &str) -> Answer {
    let image = match read_managed_image(bytes) {
        Ok(None) => return Answer::Native,
        Ok(Some(image)) => image,
        Err(error) => return Answer::Refused(format!("{} {error}", error.code())),
    };
    let specs = match rdex::clr_metadata::read_type_specs(bytes) {
        Ok(Some(specs)) => specs,
        Ok(None) => return Answer::Native,
        Err(error) => return Answer::Refused(format!("{} {error}", error.code())),
    };
    let mut lines = Vec::new();
    for ty in &image.types {
        for f in &ty.fields {
            let result = sig::decode_field_signature(&f.signature);
            maxima.note(path, &f.signature, &result, |v| Shape::of_type(&v.ty));
            let (text, _) = rendered(result, render_field);
            lines.push(format!("field\t{}\t{text}", tok(Some(f.token))));
        }
        for m in &ty.methods {
            let result = sig::decode_method_signature(&m.signature);
            maxima.note(path, &m.signature, &result, Shape::of_method);
            let (text, _) = rendered(result, render_method);
            lines.push(format!("method\t{}\t{text}", tok(Some(m.token))));
        }
    }
    for r in &image.member_refs {
        let result = sig::decode_member_ref_signature(&r.signature);
        maxima.note(path, &r.signature, &result, |v| match v {
            MemberRefSig::Method(m) => Shape::of_method(m),
            MemberRefSig::Field(f) => Shape::of_type(&f.ty),
            _ => Shape::default(),
        });
        let (text, _) = rendered(result, render_member_ref);
        lines.push(format!("memberref\t{}\t{text}", tok(Some(r.token))));
    }
    for s in &specs {
        let result = sig::decode_type_spec_signature(&s.signature);
        maxima.note(path, &s.signature, &result, Shape::of_type);
        let (text, _) = rendered(result, render_type);
        lines.push(format!("typespec\t{}\t{text}", tok(Some(s.token))));
    }
    Answer::Lines(lines)
}

/// What a signature leg found.
#[derive(Debug, Default)]
struct SigTally {
    files: u64,
    managed: u64,
    native: u64,
    both_refused: u64,
    /// The files both readers refused (task FUZZ: the batch leg asks which
    /// read of rdex's refused, and whether SRM reading every signature did).
    refused_by_both: std::collections::BTreeSet<String>,
    /// Per kind (`field`, `method`, `memberref`, `typespec`).
    kinds: BTreeMap<String, Agreement>,
    /// Of the agreed lines, the ones both readers answered `refused`, per
    /// kind.
    refused_agreed: BTreeMap<String, u64>,
    /// Of the agreed lines, the ones decoded with bytes left after the
    /// signature.
    trailing_agreed: u64,
    disagreements: Vec<String>,
    disagreement_count: u64,
    /// What rdex's trees measured.
    maxima: Maxima,
    srm_version: String,
}

impl SigTally {
    fn disagree(&mut self, what: String) {
        self.disagreement_count += 1;
        if self.disagreements.len() < disagreements_kept() {
            self.disagreements.push(what);
        }
    }

    fn agreed(&self, kind: &str) -> u64 {
        self.kinds.get(kind).map_or(0, |a| a.agreed)
    }
}

fn compare_signatures_one(tally: &mut SigTally, path: &str, srm: Answer) {
    tally.files += 1;
    let bytes = std::fs::read(path).unwrap_or_else(|error| panic!("reading {path}: {error}"));
    let mut maxima = std::mem::take(&mut tally.maxima);
    let rdex = rdex_signature_lines(&bytes, &mut maxima, path);
    tally.maxima = maxima;
    match (srm, rdex) {
        (Answer::Native, Answer::Native) => tally.native += 1,
        (Answer::Refused(_), Answer::Refused(_)) => {
            tally.both_refused += 1;
            tally.refused_by_both.insert(path.to_string());
        }
        (Answer::Lines(srm), Answer::Lines(rdex)) => {
            tally.managed += 1;
            let mut counts: BTreeMap<&str, i64> = BTreeMap::new();
            for line in &srm {
                *counts.entry(line.as_str()).or_default() += 1;
            }
            for line in &rdex {
                *counts.entry(line.as_str()).or_default() -= 1;
            }
            // Agreed: per line, the copies both sides hold.
            let mut srm_copies: BTreeMap<&str, u64> = BTreeMap::new();
            for line in &srm {
                *srm_copies.entry(line.as_str()).or_default() += 1;
            }
            let mut rdex_copies: BTreeMap<&str, u64> = BTreeMap::new();
            for line in &rdex {
                *rdex_copies.entry(line.as_str()).or_default() += 1;
            }
            for (line, &n) in &srm_copies {
                let shared = n.min(rdex_copies.get(line).copied().unwrap_or(0));
                if shared == 0 {
                    continue;
                }
                let kind = kind_of(line).to_string();
                tally.kinds.entry(kind.clone()).or_default().agreed += shared;
                if line.ends_with("\trefused") {
                    *tally.refused_agreed.entry(kind).or_default() += shared;
                } else if !line.ends_with("\trest=0") {
                    tally.trailing_agreed += shared;
                }
            }
            for (line, count) in counts {
                let entry = tally.kinds.entry(kind_of(line).to_string()).or_default();
                if count > 0 {
                    entry.srm_only += count as u64;
                    tally.disagree(format!("{path}: SRM only ({count}x): {line}"));
                } else if count < 0 {
                    entry.rdex_only += (-count) as u64;
                    tally.disagree(format!("{path}: rdex only ({}x): {line}", -count));
                }
            }
        }
        (srm, rdex) => {
            let (srm, rdex) = (describe(&srm), describe(&rdex));
            tally.disagree(format!("{path}: SRM answered {srm} and rdex {rdex}"));
        }
    }
}

/// Run the helper's `--signatures` mode over `paths` and compare each
/// assembly as its section streams in.
fn compare_signatures(helper: &clr_fixture::Helper, paths: &[PathBuf]) -> SigTally {
    let out = helper.dump_signatures(paths);
    let file = std::fs::File::open(&out)
        .unwrap_or_else(|error| panic!("opening {}: {error}", out.display()));
    let mut tally = SigTally::default();
    let mut current: Option<(String, Option<Answer>, Vec<String>)> = None;
    for line in std::io::BufReader::new(file).lines() {
        let line = line.unwrap_or_else(|error| panic!("reading the SRM dump: {error}"));
        if let Some(version) = line.strip_prefix("srm\t") {
            tally.srm_version = version.to_string();
        } else if let Some(path) = line.strip_prefix("file\t") {
            current = Some((path.to_string(), None, Vec::new()));
        } else if line == "end" {
            let (path, answer, lines) = current.take().expect("an `end` after a `file`");
            compare_signatures_one(&mut tally, &path, answer.unwrap_or(Answer::Lines(lines)));
        } else if let Some((_, answer, lines)) = current.as_mut() {
            if line == "native" {
                *answer = Some(Answer::Native);
            } else if let Some(why) = line.strip_prefix("refused\t") {
                *answer = Some(Answer::Refused(why.to_string()));
            } else {
                lines.push(line);
            }
        }
    }
    let _ = std::fs::remove_file(&out);
    assert_eq!(
        tally.files,
        paths.len() as u64,
        "the SRM signature dump covered {} of the {} assemblies asked for",
        tally.files,
        paths.len()
    );
    tally
}

fn signature_report(title: &str, tally: &SigTally) -> String {
    let mut out = format!(
        "\n{title} — reference: System.Reflection.Metadata {} SignatureDecoder (via srm_dump.cs --signatures)\n  assemblies: {} ({} managed and compared, {} native to both, {} refused by both)\n  signatures per kind (agreed / SRM only / rdex only; of the agreed, refused by both):\n",
        tally.srm_version, tally.files, tally.managed, tally.native, tally.both_refused
    );
    for (kind, a) in &tally.kinds {
        let _ = writeln!(
            out,
            "    {kind:<10} {:>9} / {} / {}; refused by both {}",
            a.agreed,
            a.srm_only,
            a.rdex_only,
            tally.refused_agreed.get(kind).copied().unwrap_or(0)
        );
    }
    let _ = writeln!(
        out,
        "  of the agreed, decoded with bytes after the signature: {}\n  measured maxima (rdex's trees): depth {} ({}), longest list {}, longest blob {} bytes ({})\n  decoded by rdex and not canonical (Decoded::non_canonical or trailing): {}\n  disagreements: {}",
        tally.trailing_agreed,
        tally.maxima.shape.depth,
        tally.maxima.deepest_in,
        tally.maxima.shape.list,
        tally.maxima.bytes,
        tally.maxima.largest_in,
        tally.maxima.non_canonical,
        tally.disagreement_count
    );
    for line in &tally.disagreements {
        let _ = writeln!(out, "    {line}");
    }
    out
}

/// The fixture's four builds and the signature fixture: every `Field`,
/// `MethodDef`, `MemberRef` and `TypeSpec` signature, decoded by both
/// readers, line for line.
#[test]
fn every_signature_of_the_fixture_decodes_as_the_hosts_decoder_does() {
    let Some(helper) = helper_or_skip() else {
        return;
    };
    let mut paths = Vec::new();
    for variant in Variant::ALL {
        match clr_fixture::build(variant) {
            Ok(built) => paths.push(built.exe),
            Err(skip) => {
                skip.require(REQUIRE_CLR_ORACLE);
                return;
            }
        }
    }
    match clr_fixture::build_signatures() {
        Ok(built) => paths.push(built.exe),
        Err(skip) => {
            skip.require(REQUIRE_CLR_ORACLE);
            return;
        }
    }
    let tally = compare_signatures(&helper, &paths);
    eprintln!(
        "{}",
        signature_report(
            "signatures: the fixture's four variants and the signature fixture",
            &tally
        )
    );
    assert_eq!(
        tally.disagreement_count, 0,
        "rdex's signature decoder and SRM's disagree on the fixture; the lines are above"
    );
    assert_eq!(
        tally.maxima.non_canonical, 0,
        "a compiled signature rdex decoded is not canonical (a wide element type, an array shape past its rank, or bytes after it)"
    );
    assert_eq!(tally.managed, paths.len() as u64);
    // Anti-vacuity: every kind is present, and the filler's methods too.
    let filler = (clr_fixture::LARGE_FILLER + clr_fixture::HUGE_FILLER) as u64;
    assert!(tally.agreed("method") >= 2 * filler);
    for kind in ["field", "memberref", "typespec"] {
        assert!(tally.agreed(kind) > 0, "no {kind} signature compared");
    }
}

/// Every managed assembly the host ships (the directories the module doc
/// names): every signature, line for line.
#[test]
fn every_signature_of_the_shipped_assemblies_decodes_as_the_hosts_decoder_does() {
    let Some(helper) = helper_or_skip() else {
        return;
    };
    let paths = shipped_assemblies();
    let tally = compare_signatures(&helper, &paths);
    eprintln!(
        "{}",
        signature_report("signatures: the host's shipped assemblies", &tally)
    );
    assert_eq!(
        tally.disagreement_count, 0,
        "rdex's signature decoder and SRM's disagree on a shipped assembly; the lines are above"
    );
    assert_eq!(
        tally.maxima.non_canonical, 0,
        "a compiled signature rdex decoded is not canonical (a wide element type, an array shape past its rank, or bytes after it)"
    );
    assert!(tally.managed >= 300, "{} managed assemblies", tally.managed);
    // Floors: this slice's first run (2026-09-24, this host: Framework 4.8
    // and .NET 10.0.12) compared 398,713 field, 697,507 method, 253,314
    // MemberRef and 38,656 TypeSpec signatures; the floors are those counts
    // rounded down to the thousand, so a runtime update that drops a few
    // members does not read as a defect and a population that quietly
    // shrinks does.
    for (kind, floor) in [
        ("field", 398_000u64),
        ("method", 697_000),
        ("memberref", 253_000),
        ("typespec", 38_000),
    ] {
        assert!(
            tally.agreed(kind) >= floor,
            "{} {kind} signatures agreed, below the floor of {floor}: the population shrank",
            tally.agreed(kind)
        );
    }
}

/// Both pinned winmd files of the R9 metadata store, opened through its
/// verified `open`: every signature, line for line.
#[test]
fn every_signature_of_the_pinned_winmd_files_decodes_as_the_hosts_decoder_does() {
    let Some(helper) = helper_or_skip() else {
        return;
    };
    let leg = "every_signature_of_the_pinned_winmd_files_decodes_as_the_hosts_decoder_does";
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("r9t1-winmd");
    std::fs::create_dir_all(&dir)
        .unwrap_or_else(|error| panic!("creating {}: {error}", dir.display()));
    let mut paths = Vec::new();
    for name in ["Windows.Win32.winmd", "Windows.Wdk.winmd"] {
        let Some(bytes) = win32_metadata::open_or_skip(leg, name) else {
            return;
        };
        // The helper reads a path: the verified bytes, written where it can
        // read them.
        let path = dir.join(name);
        std::fs::write(&path, &bytes)
            .unwrap_or_else(|error| panic!("writing {}: {error}", path.display()));
        paths.push(path);
    }
    let tally = compare_signatures(&helper, &paths);
    eprintln!(
        "{}",
        signature_report("signatures: the pinned winmd files", &tally)
    );
    assert_eq!(
        tally.disagreement_count, 0,
        "rdex's signature decoder and SRM's disagree on a pinned winmd file; the lines are above"
    );
    assert_eq!(
        tally.maxima.non_canonical, 0,
        "a compiled signature rdex decoded is not canonical (a wide element type, an array shape past its rank, or bytes after it)"
    );
    assert_eq!(tally.managed, 2, "both winmd files are managed metadata");
    // The files are pinned by SHA-256, so their counts are exact: the first
    // run's (2026-09-24). Neither file has a TypeSpec row.
    for (kind, count) in [
        ("field", 266_670u64),
        ("method", 75_192),
        ("memberref", 60),
        ("typespec", 0),
    ] {
        assert_eq!(
            tally.agreed(kind),
            count,
            "{kind} signatures of the pinned winmd files"
        );
    }
}

// ---------------------------------------------------------------------------
// The blob leg: signatures no compiler writes, decoded by both readers
// ---------------------------------------------------------------------------

/// ECMA-335 II.23.2's compressed unsigned encoding of `value` (at most
/// 0x1FFF_FFFF).
fn enc(value: u32) -> Vec<u8> {
    match value {
        0..=0x7F => vec![value as u8],
        0x80..=0x3FFF => vec![0x80 | (value >> 8) as u8, value as u8],
        _ => {
            assert!(
                value <= 0x1FFF_FFFF,
                "{value:#x} has no compressed encoding"
            );
            (0xC000_0000 | value).to_be_bytes().to_vec()
        }
    }
}

/// II.23.2's compressed signed encoding: the value's low 6, 13 or 28 bits
/// rotated left by one with the sign in bit 0.
fn enc_signed(value: i32) -> Vec<u8> {
    let sign = u32::from(value < 0);
    let bits = value as u32;
    if (-64..64).contains(&value) {
        enc(((bits & 0x3F) << 1) | sign)
    } else if (-8192..8192).contains(&value) {
        let raw = ((bits & 0x1FFF) << 1) | sign;
        vec![0x80 | (raw >> 8) as u8, raw as u8]
    } else {
        let raw = ((bits & 0x0FFF_FFFF) << 1) | sign;
        (0xC000_0000 | raw).to_be_bytes().to_vec()
    }
}

/// A `TypeDefOrRefOrSpecEncoded` token: tag 0 `TypeDef`, 1 `TypeRef`, 2
/// `TypeSpec`, 3 none.
fn enc_token(tag: u32, row: u32) -> Vec<u8> {
    enc((row << 2) | tag)
}

fn cat(parts: &[&[u8]]) -> Vec<u8> {
    parts.concat()
}

/// The rule by which rdex is stricter than SRM on purpose: the name of the
/// `SigError` variant, when it is one of the three.
fn stricter_rule(error: &SigError) -> Option<&'static str> {
    match error {
        SigError::TypeTokenRowOutOfRange { .. } => Some("TypeTokenRowOutOfRange"),
        SigError::DepthCeiling { .. } => Some("DepthCeiling"),
        SigError::BlobCeiling { .. } => Some("BlobCeiling"),
        SigError::ListCeiling { .. } => Some("ListCeiling"),
        _ => None,
    }
}

/// One blob for both readers.
struct BlobCase {
    kind: &'static str,
    bytes: Vec<u8>,
    label: String,
    /// `Some(rule)`: this blob exists to show rdex refusing by `rule` where
    /// SRM decodes — it must diverge exactly so.
    diverges_by: Option<&'static str>,
}

fn case(kind: &'static str, bytes: Vec<u8>, label: impl Into<String>) -> BlobCase {
    BlobCase {
        kind,
        bytes,
        label: label.into(),
        diverges_by: None,
    }
}

fn diverging(
    kind: &'static str,
    bytes: Vec<u8>,
    label: impl Into<String>,
    rule: &'static str,
) -> BlobCase {
    BlobCase {
        kind,
        bytes,
        label: label.into(),
        diverges_by: Some(rule),
    }
}

/// The hand-written cases: each boundary and each rule, named.
fn hand_blob_cases() -> Vec<BlobCase> {
    use rdex::limits::{MAX_CLR_SIG_DEPTH, MAX_CLR_SIG_PARAMS};
    let mut cases = Vec::new();
    // Compressed-integer boundaries, where nothing else can go wrong: a
    // generic parameter's number.
    for value in [0u32, 1, 0x7F, 0x80, 0x3FFF, 0x4000, 0x1FFF_FFFF] {
        cases.push(case(
            "typespec",
            cat(&[&[0x13], &enc(value)]),
            format!("VAR {value:#x}"),
        ));
        cases.push(case(
            "typespec",
            cat(&[&[0x1E], &enc(value)]),
            format!("MVAR {value:#x}"),
        ));
    }
    // The same values in wider encodings than they need, and the element
    // type itself in two and four bytes.
    cases.push(case(
        "typespec",
        vec![0x13, 0x80, 0x7F],
        "VAR 0x7F in two bytes",
    ));
    cases.push(case(
        "typespec",
        vec![0x13, 0xC0, 0, 0, 0x7F],
        "VAR 0x7F in four bytes",
    ));
    cases.push(case("typespec", vec![0x80, 0x08], "I4 in two bytes"));
    cases.push(case("typespec", vec![0xC0, 0, 0, 0x08], "I4 in four bytes"));
    cases.push(case("typespec", vec![0x80, 0x0F, 0x08], "PTR in two bytes"));
    for bad in [0xE0u8, 0xF0, 0xFF] {
        cases.push(case(
            "typespec",
            vec![bad, 0, 0, 0, 0],
            format!("element {bad:#x}"),
        ));
        cases.push(case(
            "typespec",
            vec![0x13, bad, 0, 0, 0],
            format!("VAR count {bad:#x}"),
        ));
    }
    // A general array: rank, sizes and signed lower bounds at every width's
    // edge.
    let sizes = [0x7Fu32, 0x80, 0x3FFF, 0x4000, 0x1FFF_FFFF];
    let bounds = [
        -64i32,
        63,
        64,
        -65,
        -8192,
        8191,
        8192,
        -8193,
        -0x1000_0000,
        0x0FFF_FFFF,
        0,
        -1,
    ];
    let mut array = vec![0x14, 0x08];
    array.extend(enc(0x80));
    array.extend(enc(sizes.len() as u32));
    for s in sizes {
        array.extend(enc(s));
    }
    array.extend(enc(bounds.len() as u32));
    for b in bounds {
        array.extend(enc_signed(b));
    }
    cases.push(case(
        "typespec",
        array,
        "ARRAY: sizes and lower bounds at every edge",
    ));
    cases.push(case(
        "typespec",
        vec![0x14, 0x08, 0x02, 0x00, 0x00],
        "ARRAY rank 2, nothing given",
    ));
    cases.push(case(
        "typespec",
        vec![0x14, 0x08, 0x01, 0x03, 0x01, 0x02, 0x03, 0x00],
        "ARRAY with more sizes than its rank",
    ));
    // II.23.2.13: rank 1 or more, one size and one bound per dimension at
    // most. SRM reads these; rdex reads them too and marks them
    // `NonCanonical` (checked below).
    cases.push(case(
        "typespec",
        vec![0x14, 0x08, 0x00, 0x00, 0x00],
        "ARRAY rank 0",
    ));
    cases.push(case(
        "typespec",
        vec![0x14, 0x08, 0x00, 0x02, 0x01, 0x01, 0x01, 0x7F],
        "ARRAY rank 0 with sizes and a bound",
    ));
    cases.push(case(
        "typespec",
        vec![0x14, 0x08, 0x01, 0x00, 0x02, 0x00, 0x7F],
        "ARRAY with more lower bounds than its rank",
    ));
    // Type tokens: every table, rows at each width's edge, and the rules.
    for (tag, table) in [(0u32, "TypeDef"), (1, "TypeRef")] {
        for row in [1u32, 0x1F, 0x20, 0xFFF, 0x1000, 0x7F_FFFF, 0xFF_FFFF] {
            for (code, name) in [(0x12u8, "CLASS"), (0x11, "VALUETYPE")] {
                cases.push(case(
                    "typespec",
                    cat(&[&[code], &enc_token(tag, row)]),
                    format!("{name} {table} row {row:#x}"),
                ));
            }
        }
    }
    cases.push(case(
        "typespec",
        cat(&[&[0x12], &enc_token(2, 1)]),
        "CLASS TypeSpec 1",
    ));
    cases.push(case(
        "typespec",
        cat(&[&[0x11], &enc_token(2, 1)]),
        "VALUETYPE TypeSpec 1",
    ));
    cases.push(case("typespec", vec![0x12, 0x03], "CLASS tag 3"));
    cases.push(case("typespec", vec![0x12, 0x00], "CLASS TypeDef row 0"));
    cases.push(case("typespec", vec![0x12, 0x01], "CLASS TypeRef row 0"));
    cases.push(diverging(
        "typespec",
        cat(&[&[0x12], &enc_token(1, 0x100_0001)]),
        "CLASS TypeRef row 0x1000001 (past 24 bits)",
        "TypeTokenRowOutOfRange",
    ));
    cases.push(case(
        "typespec",
        cat(&[&[0x12], &enc_token(0, 0x100_0001)]),
        "CLASS TypeDef row 0x1000001 (past 24 bits)",
    ));
    for (code, name) in [(0x1Fu8, "modreq"), (0x20, "modopt")] {
        for tag in 0..3u32 {
            cases.push(case(
                "typespec",
                cat(&[&[code], &enc_token(tag, 7), &[0x08]]),
                format!("{name} tag {tag}"),
            ));
        }
        cases.push(case(
            "typespec",
            cat(&[
                &[code],
                &enc_token(1, 1),
                &[code],
                &enc_token(2, 2),
                &[0x0F, code],
                &enc_token(0, 3),
                &[0x08],
            ]),
            format!("{name} chain around a pointer"),
        ));
        cases.push(case(
            "typespec",
            vec![code, 0x03, 0x08],
            format!("{name} tag 3"),
        ));
        cases.push(case(
            "typespec",
            vec![code, 0x05],
            format!("{name} with no type after it"),
        ));
    }
    cases.push(diverging(
        "typespec",
        cat(&[&[0x1F], &enc_token(1, 0x100_0001), &[0x08]]),
        "modreq TypeRef row 0x1000001 (past 24 bits)",
        "TypeTokenRowOutOfRange",
    ));
    for (code, name) in [(0x1Fu8, "modreq"), (0x20, "modopt")] {
        cases.push(diverging(
            "typespec",
            cat(&[&[code], &enc_token(2, 0x100_0001), &[0x08]]),
            format!("{name} TypeSpec row 0x1000001 (past 24 bits)"),
            "TypeTokenRowOutOfRange",
        ));
    }
    // The blob ceiling: a blob of exactly MAX_CLR_SIG_BYTES is read (an
    // `I4` and the rest trailing), one byte more is refused before reading.
    let long = |len: usize| {
        let mut blob = vec![0x08];
        blob.resize(len, 0x00);
        blob
    };
    cases.push(case(
        "typespec",
        long(rdex::limits::MAX_CLR_SIG_BYTES),
        "a blob of exactly MAX_CLR_SIG_BYTES",
    ));
    cases.push(diverging(
        "typespec",
        long(rdex::limits::MAX_CLR_SIG_BYTES + 1),
        "a blob one byte past MAX_CLR_SIG_BYTES",
        "BlobCeiling",
    ));
    // GENERICINST: arguments, none, and a generic type that is no class.
    cases.push(case(
        "typespec",
        cat(&[&[0x15, 0x12], &enc_token(1, 2), &[0x02, 0x08, 0x13, 0x00]]),
        "GENERICINST CLASS, two arguments",
    ));
    cases.push(case(
        "typespec",
        cat(&[
            &[0x15, 0x11],
            &enc_token(0, 2),
            &[0x01, 0x15, 0x12],
            &enc_token(1, 3),
            &[0x01, 0x1E, 0x01],
        ]),
        "GENERICINST nested in GENERICINST",
    ));
    cases.push(case(
        "typespec",
        cat(&[&[0x15, 0x12], &enc_token(1, 2), &[0x00]]),
        "GENERICINST, no argument",
    ));
    cases.push(case(
        "typespec",
        vec![0x15, 0x08, 0x01, 0x08],
        "GENERICINST of I4",
    ));
    cases.push(case(
        "typespec",
        vec![0x15, 0x13, 0x00, 0x01, 0x0E],
        "GENERICINST of VAR",
    ));
    // SENTINEL: where it may stand and where it may not.
    cases.push(case(
        "method",
        vec![0x05, 0x03, 0x01, 0x08, 0x41, 0x08, 0x0E],
        "VARARG, sentinel after one",
    ));
    cases.push(case(
        "method",
        vec![0x05, 0x02, 0x01, 0x41, 0x08, 0x08],
        "VARARG, sentinel first",
    ));
    cases.push(case(
        "method",
        vec![0x05, 0x01, 0x01, 0x41, 0x08],
        "VARARG, sentinel then the only one",
    ));
    cases.push(case(
        "method",
        vec![0x05, 0x01, 0x01, 0x41],
        "VARARG, sentinel and nothing after",
    ));
    cases.push(case(
        "method",
        vec![0x05, 0x02, 0x01, 0x41, 0x41, 0x08],
        "two sentinels",
    ));
    cases.push(case(
        "method",
        vec![0x00, 0x02, 0x01, 0x08, 0x41, 0x08],
        "DEFAULT with a sentinel",
    ));
    cases.push(case(
        "method",
        vec![0x05, 0x00, 0x41],
        "sentinel as the return type",
    ));
    cases.push(case("typespec", vec![0x41, 0x08], "sentinel as a type"));
    cases.push(case(
        "typespec",
        vec![0x15, 0x08, 0x01, 0x41],
        "sentinel as a type argument",
    ));
    cases.push(case(
        "memberref",
        vec![0x05, 0x02, 0x01, 0x08, 0x41, 0x0E],
        "a vararg call site",
    ));
    // Every header byte, for every kind that has one, and inside FNPTR.
    for h in 0..=0xFFu8 {
        cases.push(case(
            "method",
            vec![h, 0x01, 0x01, 0x08, 0x08],
            format!("method header {h:#04x}"),
        ));
        cases.push(case(
            "field",
            vec![h, 0x08],
            format!("field header {h:#04x}"),
        ));
        cases.push(case(
            "memberref",
            vec![h, 0x01, 0x01, 0x08, 0x08],
            format!("memberref header {h:#04x} (method shape)"),
        ));
        cases.push(case(
            "memberref",
            vec![h, 0x08],
            format!("memberref header {h:#04x} (field shape)"),
        ));
        cases.push(case(
            "typespec",
            vec![0x1B, h, 0x01, 0x01, 0x08, 0x08],
            format!("FNPTR header {h:#04x}"),
        ));
    }
    // Every element-type byte in a type's place, with the same tail.
    for code in 0..=0xFFu8 {
        cases.push(case(
            "typespec",
            vec![code, 0x08, 0x01, 0x00, 0x00],
            format!("element byte {code:#04x}"),
        ));
        cases.push(case(
            "field",
            vec![0x06, code, 0x08, 0x01, 0x00, 0x00],
            format!("field of element byte {code:#04x}"),
        ));
    }
    // Empty blobs and bytes after the signature.
    for kind in ["method", "field", "memberref", "typespec"] {
        cases.push(case(kind, Vec::new(), format!("empty {kind}")));
    }
    cases.push(case(
        "typespec",
        vec![0x08, 0xFF, 0xFF],
        "I4 and two bytes after it",
    ));
    cases.push(case(
        "field",
        vec![0x06, 0x08, 0x00],
        "a field and a zero after it",
    ));
    cases.push(case(
        "method",
        vec![0x00, 0x00, 0x01, 0x01, 0x01],
        "a method and two bytes after it",
    ));
    // The depth ceiling: its last level read, the next refused, through
    // pointers, modifiers and function pointers.
    let deep = |levels: usize, head: &[u8]| -> Vec<u8> {
        let mut blob: Vec<u8> = head.repeat(levels - 1);
        blob.push(0x08);
        blob
    };
    cases.push(case(
        "typespec",
        deep(MAX_CLR_SIG_DEPTH, &[0x0F]),
        "64 levels of PTR",
    ));
    cases.push(diverging(
        "typespec",
        deep(MAX_CLR_SIG_DEPTH + 1, &[0x0F]),
        "65 levels of PTR",
        "DepthCeiling",
    ));
    cases.push(case(
        "typespec",
        deep(MAX_CLR_SIG_DEPTH, &[0x20, 0x05]),
        "64 levels of modopt",
    ));
    cases.push(diverging(
        "typespec",
        deep(MAX_CLR_SIG_DEPTH + 1, &[0x20, 0x05]),
        "65 levels of modopt",
        "DepthCeiling",
    ));
    cases.push(case(
        "typespec",
        deep(MAX_CLR_SIG_DEPTH, &[0x1B, 0x00, 0x00]),
        "64 levels of FNPTR returning",
    ));
    cases.push(diverging(
        "typespec",
        deep(MAX_CLR_SIG_DEPTH + 1, &[0x1B, 0x00, 0x00]),
        "65 levels of FNPTR returning",
        "DepthCeiling",
    ));
    cases.push(case(
        "field",
        cat(&[&[0x06], &deep(MAX_CLR_SIG_DEPTH, &[0x1D])]),
        "a field of 64 levels",
    ));
    cases.push(diverging(
        "field",
        cat(&[&[0x06], &deep(MAX_CLR_SIG_DEPTH + 1, &[0x1D])]),
        "a field of 65 levels",
        "DepthCeiling",
    ));
    // The list ceiling: its last entry read, the next refused, per list.
    let params = |count: u32| cat(&[&[0x00], &enc(count), &[0x01], &vec![0x08; count as usize]]);
    let args = |count: u32| {
        cat(&[
            &[0x15, 0x12, 0x05],
            &enc(count),
            &vec![0x08; count as usize],
        ])
    };
    let sizes = |count: u32| {
        cat(&[
            &[0x14, 0x08, 0x01],
            &enc(count),
            &vec![0x01; count as usize],
            &[0x00],
        ])
    };
    let bounds = |count: u32| {
        cat(&[
            &[0x14, 0x08, 0x01, 0x00],
            &enc(count),
            &vec![0x7F; count as usize],
        ])
    };
    let at = MAX_CLR_SIG_PARAMS;
    cases.push(case("method", params(at), "1024 parameters"));
    cases.push(diverging(
        "method",
        params(at + 1),
        "1025 parameters",
        "ListCeiling",
    ));
    cases.push(case("typespec", args(at), "1024 generic arguments"));
    cases.push(diverging(
        "typespec",
        args(at + 1),
        "1025 generic arguments",
        "ListCeiling",
    ));
    cases.push(case("typespec", sizes(at), "1024 array sizes"));
    cases.push(diverging(
        "typespec",
        sizes(at + 1),
        "1025 array sizes",
        "ListCeiling",
    ));
    cases.push(case("typespec", bounds(at), "1024 array lower bounds"));
    cases.push(diverging(
        "typespec",
        bounds(at + 1),
        "1025 array lower bounds",
        "ListCeiling",
    ));
    // A count far past the blob: both refuse, and rdex reserves nothing.
    cases.push(case(
        "method",
        vec![0x00, 0xDF, 0xFF, 0xFF, 0xFF, 0x01],
        "0x1FFFFFFF parameters, none there",
    ));
    cases.push(case(
        "typespec",
        vec![0x15, 0x08, 0xDF, 0xFF, 0xFF, 0xFF],
        "0x1FFFFFFF arguments, none there",
    ));
    cases.push(case(
        "typespec",
        vec![0x14, 0x08, 0x01, 0xDF, 0xFF, 0xFF, 0xFF],
        "0x1FFFFFFF sizes, none there",
    ));
    // Every shape a real signature has, together.
    cases.push(case(
        "method",
        cat(&[
            &[0x30, 0x02, 0x04],
            &[0x10, 0x1E, 0x00],
            &[0x0F, 0x1F],
            &enc_token(1, 9),
            &[0x08],
            &[0x10, 0x15, 0x11],
            &enc_token(0, 4),
            &[0x01, 0x13, 0x01],
            &[0x1B, 0x09, 0x01, 0x18, 0x1D, 0x0E],
            &[0x16],
        ]),
        "generic instance method with every constructor",
    ));
    // Every prefix of every short case: the blob ending anywhere.
    let mut prefixes = Vec::new();
    for c in &cases {
        if c.bytes.len() <= 48 && c.diverges_by.is_none() {
            for end in 0..c.bytes.len() {
                prefixes.push(case(
                    c.kind,
                    c.bytes[..end].to_vec(),
                    format!("{} cut at {end}", c.label),
                ));
            }
        }
    }
    cases.extend(prefixes);
    cases
}

/// SplitMix64: the generated cases are the same on every run.
struct SplitMix(u64);

impl SplitMix {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }

    fn pick<T: Copy>(&mut self, items: &[T]) -> T {
        items[self.below(items.len() as u64) as usize]
    }
}

/// A value for a compressed position: small mostly, and each width's edges.
fn gen_number(rng: &mut SplitMix) -> u32 {
    match rng.below(8) {
        0 => rng.pick(&[0x7F, 0x80, 0x3FFF, 0x4000, 0x1FFF_FFFF]),
        1 => rng.below(0x1FFF_FFFF) as u32,
        _ => rng.below(20) as u32,
    }
}

fn gen_token(rng: &mut SplitMix, out: &mut Vec<u8>) {
    let tag = if rng.below(16) == 0 {
        3
    } else {
        rng.below(3) as u32
    };
    let row = match rng.below(6) {
        0 => rng.pick(&[0u32, 0x1F, 0x20, 0xFFF, 0x1000, 0xFF_FFFF]),
        _ => 1 + rng.below(40) as u32,
    };
    out.extend(enc_token(tag, row));
}

fn gen_type(rng: &mut SplitMix, depth: u32, out: &mut Vec<u8>) {
    const PRIMITIVES: &[u8] = &[
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x16,
        0x18, 0x19, 0x1C,
    ];
    if depth >= 12 || rng.below(3) == 0 {
        out.push(rng.pick(PRIMITIVES));
        return;
    }
    let code = rng.pick(&[
        0x0Fu8, 0x10, 0x45, 0x1D, 0x14, 0x15, 0x1B, 0x1F, 0x20, 0x13, 0x1E, 0x12, 0x11,
    ]);
    out.push(code);
    match code {
        0x0F | 0x10 | 0x45 | 0x1D => gen_type(rng, depth + 1, out),
        0x14 => {
            gen_type(rng, depth + 1, out);
            out.extend(enc(gen_number(rng) % 40));
            let sizes = rng.below(4) as u32;
            out.extend(enc(sizes));
            for _ in 0..sizes {
                out.extend(enc(gen_number(rng)));
            }
            let bounds = rng.below(4) as u32;
            out.extend(enc(bounds));
            for _ in 0..bounds {
                let magnitude = gen_number(rng) & 0x0FFF_FFFF;
                let value = if rng.below(2) == 0 {
                    magnitude as i32
                } else {
                    -(magnitude as i32)
                };
                out.extend(enc_signed(value.clamp(-0x1000_0000, 0x0FFF_FFFF)));
            }
        }
        0x15 => {
            gen_type(rng, depth + 1, out);
            let count = rng.below(4) as u32;
            out.extend(enc(count));
            for _ in 0..count {
                gen_type(rng, depth + 1, out);
            }
        }
        0x1B => gen_method(rng, depth + 1, out),
        0x1F | 0x20 => {
            gen_token(rng, out);
            gen_type(rng, depth + 1, out);
        }
        0x13 | 0x1E => out.extend(enc(gen_number(rng))),
        _ => gen_token(rng, out),
    }
}

fn gen_method(rng: &mut SplitMix, depth: u32, out: &mut Vec<u8>) {
    let kind = if rng.below(10) == 0 {
        rng.below(16) as u8
    } else {
        rng.pick(&[0x00u8, 0x01, 0x02, 0x03, 0x04, 0x05, 0x08, 0x09])
    };
    let flags = rng.pick(&[0x00u8, 0x10, 0x20, 0x30, 0x60, 0x70]);
    let header = kind | flags;
    out.push(header);
    if header & 0x10 != 0 {
        out.extend(enc(gen_number(rng) % 8));
    }
    let count = rng.below(6) as u32;
    out.extend(enc(count));
    gen_type(rng, depth, out);
    let sentinel = if rng.below(4) == 0 {
        Some(rng.below(u64::from(count) + 1) as u32)
    } else {
        None
    };
    for index in 0..count {
        if sentinel == Some(index) {
            out.push(0x41);
        }
        gen_type(rng, depth, out);
    }
}

/// `count` generated blobs, a quarter of them then damaged: a byte
/// replaced, the blob cut, or bytes appended.
fn generated_blob_cases(seed: u64, count: usize) -> Vec<BlobCase> {
    let mut rng = SplitMix(seed);
    let mut cases = Vec::with_capacity(count);
    for index in 0..count {
        let kind = rng.pick(&["method", "field", "memberref", "typespec"]);
        let mut bytes = Vec::new();
        match kind {
            "method" => gen_method(&mut rng, 0, &mut bytes),
            "field" => {
                bytes.push(if rng.below(10) == 0 {
                    rng.below(256) as u8
                } else {
                    0x06
                });
                gen_type(&mut rng, 0, &mut bytes);
            }
            "memberref" => {
                if rng.below(2) == 0 {
                    gen_method(&mut rng, 0, &mut bytes);
                } else {
                    bytes.push(0x06);
                    gen_type(&mut rng, 0, &mut bytes);
                }
            }
            _ => gen_type(&mut rng, 0, &mut bytes),
        }
        let damage = match rng.below(12) {
            0 if !bytes.is_empty() => {
                let at = rng.below(bytes.len() as u64) as usize;
                bytes[at] = rng.below(256) as u8;
                "a byte replaced"
            }
            1 if !bytes.is_empty() => {
                let at = rng.below(bytes.len() as u64) as usize;
                bytes.truncate(at);
                "cut"
            }
            2 => {
                for _ in 0..=rng.below(3) {
                    bytes.push(rng.below(256) as u8);
                }
                "bytes appended"
            }
            _ => "intact",
        };
        cases.push(case(kind, bytes, format!("generated {index} ({damage})")));
    }
    cases
}

/// rdex's answer for one blob: the line's tail, and its refusal.
fn rdex_blob(kind: &str, bytes: &[u8]) -> (String, Option<SigError>) {
    match kind {
        "method" => rendered(sig::decode_method_signature(bytes), render_method),
        "field" => rendered(sig::decode_field_signature(bytes), render_field),
        "memberref" => rendered(sig::decode_member_ref_signature(bytes), render_member_ref),
        "typespec" => rendered(sig::decode_type_spec_signature(bytes), render_type),
        other => panic!("no decoder for {other}"),
    }
}

/// Hand-written blobs at every boundary and every rule of the grammar,
/// every prefix of the short ones, and 20,000 generated ones (a quarter
/// damaged), decoded from their bytes alone by SRM's `SignatureDecoder` and
/// by rdex: each answer equal — the text, `rest=`, or both refusing —
/// except where rdex refuses by one of its three stricter rules, which the
/// hand-written cases show one by one and the printout counts.
#[test]
fn signature_blobs_at_every_boundary_decode_as_the_hosts_decoder_does() {
    let Some(helper) = helper_or_skip() else {
        return;
    };
    let hand = hand_blob_cases();
    let hand_count = hand.len();
    let mut cases = hand;
    cases.extend(generated_blob_cases(0x5239_5431_5349_4753, 20_000));
    let input: Vec<(&str, Vec<u8>)> = cases.iter().map(|c| (c.kind, c.bytes.clone())).collect();
    let out = helper.dump_blobs(&input);
    let text = std::fs::read_to_string(&out)
        .unwrap_or_else(|error| panic!("reading {}: {error}", out.display()));
    let _ = std::fs::remove_file(&out);
    let mut srm_version = String::new();
    let mut srm: Vec<Option<String>> = vec![None; cases.len()];
    for line in text.lines() {
        if let Some(version) = line.strip_prefix("srm\t") {
            srm_version = version.to_string();
            continue;
        }
        let mut parts = line.splitn(4, '\t');
        let (Some("blob"), Some(number), Some(_kind), Some(answer)) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            panic!("an SRM blob line out of format: {line:?}");
        };
        let number: usize = number.parse().expect("a line number");
        srm[number - 1] = Some(answer.to_string());
    }
    let mut decoded = 0u64;
    let mut refused = 0u64;
    let mut stricter: BTreeMap<(&'static str, bool), u64> = BTreeMap::new();
    let mut disagreements = Vec::new();
    for (index, c) in cases.iter().enumerate() {
        let srm = srm[index]
            .as_deref()
            .unwrap_or_else(|| panic!("SRM gave no answer for {}", c.label));
        let (rdex, error) = rdex_blob(c.kind, &c.bytes);
        let rule = error.as_ref().and_then(stricter_rule);
        let hand = index < hand_count;
        match (c.diverges_by, rdex == srm) {
            (None, true) => {
                if srm == "refused" {
                    refused += 1;
                } else {
                    decoded += 1;
                }
            }
            (Some(expected), false)
                if rule == Some(expected) && srm != "refused" && !srm.starts_with("error") =>
            {
                *stricter.entry((expected, hand)).or_default() += 1;
            }
            _ => disagreements.push(format!(
                "{} [{} {}]: SRM {srm:?}, rdex {rdex:?}{}{}",
                c.label,
                c.kind,
                c.bytes
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect::<String>(),
                error.map_or(String::new(), |e| format!(" ({e})")),
                c.diverges_by
                    .map_or(String::new(), |r| format!("; expected to diverge by {r}")),
            )),
        }
    }
    let mut report = format!(
        "\nsignature blobs — reference: System.Reflection.Metadata {srm_version} SignatureDecoder (via srm_dump.cs --blobs)\n  blobs: {} ({hand_count} hand-written with their prefixes, {} generated)\n  equal answers: {decoded} decoded, {refused} refused by both\n  rdex stricter by rule (SRM decodes, rdex refuses by name):\n",
        cases.len(),
        cases.len() - hand_count
    );
    for ((rule, hand), n) in &stricter {
        let _ = writeln!(
            report,
            "    {rule:<24} {n:>5} ({})",
            if *hand { "hand-written" } else { "generated" }
        );
    }
    let _ = writeln!(report, "  disagreements: {}", disagreements.len());
    for line in disagreements.iter().take(60) {
        let _ = writeln!(report, "    {line}");
    }
    eprintln!("{report}");
    assert!(
        disagreements.is_empty(),
        "rdex's signature decoder and SRM's answer a blob differently; the blobs are above"
    );
    // Every stricter rule is shown by its hand-written cases, each one
    // diverging exactly so (the loop above failed any that did not).
    for rule in [
        "TypeTokenRowOutOfRange",
        "DepthCeiling",
        "ListCeiling",
        "BlobCeiling",
    ] {
        let shown = cases[..hand_count]
            .iter()
            .filter(|c| c.diverges_by == Some(rule))
            .count() as u64;
        assert!(shown > 0, "no hand-written case shows {rule}");
        assert_eq!(stricter.get(&(rule, true)).copied(), Some(shown), "{rule}");
    }
    // No generated blob reaches a stricter rule: a divergence there is a
    // disagreement above, never counted here (review M3).
    assert!(
        stricter.keys().all(|(_, hand)| *hand),
        "a generated blob diverged by a stricter rule: {stricter:?}"
    );
    // Where SRM is looser than ECMA-335, rdex agrees on the text and marks
    // the place in `Decoded::non_canonical`; a canonical blob is unmarked.
    for (label, marked) in [
        ("I4 in two bytes", true),
        ("I4 in four bytes", true),
        ("PTR in two bytes", true),
        ("VAR 0x7F in two bytes", false),
        ("ARRAY rank 0", true),
        ("ARRAY rank 0 with sizes and a bound", true),
        ("ARRAY with more sizes than its rank", true),
        ("ARRAY with more lower bounds than its rank", true),
        ("ARRAY rank 2, nothing given", false),
        ("generic instance method with every constructor", false),
    ] {
        let c = cases
            .iter()
            .find(|c| c.label == label)
            .unwrap_or_else(|| panic!("no case {label:?}"));
        let non_canonical = match c.kind {
            "typespec" => sig::decode_type_spec_signature(&c.bytes).map(|d| d.non_canonical),
            "method" => sig::decode_method_signature(&c.bytes).map(|d| d.non_canonical),
            other => panic!("{other}"),
        }
        .unwrap_or_else(|error| panic!("{label}: {error}"));
        assert_eq!(
            !non_canonical.is_empty(),
            marked,
            "{label}: {non_canonical:?}"
        );
    }
    // Witnesses: what SRM answered for five hand-written blobs, as text —
    // so a helper that decodes nothing, or renders every type alike, cannot
    // pass as agreement. The divergence witness is the measured reason for
    // the row rule: SRM reads TypeRef and TypeSpec row 0x1000001 as row 1.
    for (label, expected) in [
        (
            "generic instance method with every constructor",
            "method(30;2;4;byref(!!0);ptr(modreq(01000009;Int32)),byref(inst(valuetype(02000004);!1)),fnptr(method(09;0;1;IntPtr;szarray(String))),TypedReference)\trest=0",
        ),
        (
            "ARRAY: sizes and lower bounds at every edge",
            "array(Int32;128;127,128,16383,16384,536870911;-64,63,64,-65,-8192,8191,8192,-8193,-268435456,268435455,0,-1)\trest=0",
        ),
        (
            "VARARG, sentinel after one",
            "method(05;0;1;Void;Int32,Int32,String)\trest=0",
        ),
        (
            "modreq TypeRef row 0x1000001 (past 24 bits)",
            "modreq(01000001;Int32)\trest=0",
        ),
        (
            "modreq TypeSpec row 0x1000001 (past 24 bits)",
            "modreq(1B000001;Int32)\trest=0",
        ),
    ] {
        let index = cases
            .iter()
            .position(|c| c.label == label)
            .unwrap_or_else(|| panic!("no case {label:?}"));
        assert_eq!(srm[index].as_deref(), Some(expected), "{label}");
    }
    // Anti-vacuity: most generated blobs decode, and many are refused.
    assert!(decoded > 10_000, "{decoded} decoded");
    assert!(refused > 1_000, "{refused} refused");
}

// ===========================================================================
// Interop tables and values (task R9 slice T2): rdex held to SRM's
// `GetImport`, `GetLayout`, `GetOffset`, `GetDefaultValue`,
// `Parameter.Attributes`, `ReadConstant` and `CustomAttribute.DecodeValue`
// ===========================================================================

use rdex::clr_metadata::attributes::{
    self, AttrError, AttrType, AttrValue, AttributeContext, AttributeTypes, ConstantValue,
    DecodedValue, EnumName, LocalTypes, NamedArgKind,
};
use rdex::clr_metadata::interop::{
    self, CharSet, ClrReadLimits, InteropDeparture, InteropEntry, InteropTables, LayoutKind,
    MappingSwitch, PInvokeCallConv,
};
use rdex::clr_metadata::table;

/// Every enum of a set of files by full name (`Ns.Outer+Inner`) and its
/// underlying type; `None` where two disagree. `srm_dump.cs`'s `EnumsOf`
/// builds the same map from SRM's reading.
type Enums = BTreeMap<String, Option<Primitive>>;

fn merge_enums(into: &mut Enums, from: &Enums) {
    for (name, underlying) in from {
        into.entry(name.clone())
            .and_modify(|seen| {
                if *seen != *underlying {
                    *seen = None;
                }
            })
            .or_insert(*underlying);
    }
}

/// The enums of `paths` as rdex reads them.
fn population_enums(paths: &[PathBuf]) -> Enums {
    let mut enums = Enums::new();
    for path in paths {
        let bytes = std::fs::read(path)
            .unwrap_or_else(|error| panic!("reading {}: {error}", path.display()));
        if let Ok(Some(image)) = read_managed_image(&bytes) {
            merge_enums(&mut enums, LocalTypes::new(&image).enums());
        }
    }
    enums
}

/// The oracle's [`AttributeTypes`], the rule `srm_dump.cs`'s `AttrTypes`
/// follows: a `TypeDef` answers from itself, a `TypeRef` and a serialized
/// name from the population's map.
struct PopulationTypes<'a> {
    image: &'a ManagedImage,
    enums: &'a Enums,
}

impl AttributeTypes for PopulationTypes<'_> {
    fn names_a_row(&mut self, ty: Token) -> bool {
        attributes::names_a_row(self.image, ty)
    }

    fn is_system_type(&mut self, ty: Token) -> bool {
        attributes::is_system_type(self.image, ty)
    }

    fn enum_underlying(&mut self, ty: Token) -> Option<Primitive> {
        if ty.table() == table::TYPE_DEF {
            return attributes::enum_underlying_of(self.image, ty);
        }
        attributes::type_ref_full_name(self.image, ty)
            .and_then(|name| self.enums.get(&name).copied().flatten())
    }

    fn enum_underlying_by_name(&mut self, name: &str) -> Option<Primitive> {
        self.enums
            .get(attributes::serialized_type_name(name))
            .copied()
            .flatten()
    }
}

fn bit(b: bool) -> u8 {
    u8::from(b)
}

fn def_or_ref(t: &Token) -> String {
    if t.table() == table::TYPE_DEF {
        format!("def({:08X})", t.0)
    } else {
        format!("ref({:08X})", t.0)
    }
}

/// An argument type in `AttrTypes`' text.
fn attr_type_text(ty: &AttrType) -> String {
    match ty {
        AttrType::Primitive(p) => primitive_name(*p).to_string(),
        AttrType::Object => "Object".to_string(),
        AttrType::SystemType(None) => "type".to_string(),
        AttrType::SystemType(Some(t)) => def_or_ref(t),
        AttrType::Enum {
            name: EnumName::Token(t),
            ..
        } => def_or_ref(t),
        AttrType::Enum {
            name: EnumName::Serialized(n),
            ..
        } => format!("name({})", esc(n)),
        AttrType::SzArray(e) => format!("szarray({})", attr_type_text(e)),
        other => panic!("an argument type the oracle does not render: {other:?}"),
    }
}

/// A value in `srm_dump.cs`'s `Val` text; `ty` is its declared type (an
/// array's elements are rendered under its element type).
fn attr_value_text(ty: &AttrType, value: &AttrValue) -> String {
    match value {
        AttrValue::Bool(b) => format!("Z:{}", bit(*b)),
        AttrValue::Char(c) => format!("C:{c:04X}"),
        AttrValue::I1(v) => format!("I1:{v}"),
        AttrValue::U1(v) => format!("U1:{v}"),
        AttrValue::I2(v) => format!("I2:{v}"),
        AttrValue::U2(v) => format!("U2:{v}"),
        AttrValue::I4(v) => format!("I4:{v}"),
        AttrValue::U4(v) => format!("U4:{v}"),
        AttrValue::I8(v) => format!("I8:{v}"),
        AttrValue::U8(v) => format!("U8:{v}"),
        AttrValue::R4(bits) => format!("R4:{bits:08X}"),
        AttrValue::R8(bits) => format!("R8:{bits:016X}"),
        AttrValue::String(None) | AttrValue::Type(None) | AttrValue::Array(None) => {
            "null".to_string()
        }
        AttrValue::String(Some(s)) => format!("S:{}", esc(s)),
        AttrValue::Type(Some(n)) => format!("T:name({})", esc(n)),
        AttrValue::Array(Some(elements)) => {
            let AttrType::SzArray(element) = ty else {
                panic!("an array value under {ty:?}");
            };
            format!(
                "[{}]",
                join(elements.iter().map(|e| attr_arg_text(element, e)))
            )
        }
        AttrValue::Boxed(inner) => attr_value_text(&inner.ty, &inner.value),
        other => panic!("a value the oracle does not render: {other:?}"),
    }
}

/// `type=value`, a boxed value under its own type (SRM's
/// `CustomAttributeTypedArgument` carries the inner type).
fn attr_arg_text(ty: &AttrType, value: &AttrValue) -> String {
    if let AttrValue::Boxed(inner) = value {
        return attr_arg_text(&inner.ty, &inner.value);
    }
    format!("{}={}", attr_type_text(ty), attr_value_text(ty, value))
}

fn attribute_text(result: &Result<DecodedValue<attributes::AttributeValue>, AttrError>) -> String {
    match result {
        Ok(decoded) => {
            let value = &decoded.value;
            let fixed = value
                .fixed
                .iter()
                .map(|a| attr_arg_text(&a.ty, &a.value))
                .collect::<Vec<_>>()
                .join(";");
            let named = value
                .named
                .iter()
                .map(|n| {
                    format!(
                        "{}:{}:{}",
                        match n.kind {
                            NamedArgKind::Field => "F",
                            _ => "P",
                        },
                        n.name.as_deref().map_or("null".to_string(), esc),
                        attr_arg_text(&n.arg.ty, &n.arg.value)
                    )
                })
                .collect::<Vec<_>>()
                .join(";");
            format!("{fixed}|{named}")
        }
        Err(AttrError::Unresolved { .. }) => "unresolved".to_string(),
        Err(_) => "refused".to_string(),
    }
}

fn constant_text(result: &Result<DecodedValue<ConstantValue>, AttrError>) -> String {
    let Ok(decoded) = result else {
        return "refused".to_string();
    };
    match &decoded.value {
        ConstantValue::String(units) => {
            let mut out = "U16:".to_string();
            for u in units {
                let _ = write!(out, "{u:04X}");
            }
            out
        }
        ConstantValue::NullRef => "null".to_string(),
        ConstantValue::Bool(b) => format!("Z:{}", bit(*b)),
        ConstantValue::Char(c) => format!("C:{c:04X}"),
        ConstantValue::I1(v) => format!("I1:{v}"),
        ConstantValue::U1(v) => format!("U1:{v}"),
        ConstantValue::I2(v) => format!("I2:{v}"),
        ConstantValue::U2(v) => format!("U2:{v}"),
        ConstantValue::I4(v) => format!("I4:{v}"),
        ConstantValue::U4(v) => format!("U4:{v}"),
        ConstantValue::I8(v) => format!("I8:{v}"),
        ConstantValue::U8(v) => format!("U8:{v}"),
        ConstantValue::R4(bits) => format!("R4:{bits:08X}"),
        ConstantValue::R8(bits) => format!("R8:{bits:016X}"),
        other => panic!("a constant the oracle does not render: {other:?}"),
    }
}

fn char_set_number(c: CharSet) -> u8 {
    match c {
        CharSet::NotSpec => 0,
        CharSet::Ansi => 1,
        CharSet::Unicode => 2,
        CharSet::Auto => 3,
        other => panic!("{other:?}"),
    }
}

fn switch_number(s: MappingSwitch) -> u8 {
    match s {
        MappingSwitch::Unspecified => 0,
        MappingSwitch::Enabled => 1,
        MappingSwitch::Disabled => 2,
        MappingSwitch::Both => 3,
        other => panic!("{other:?}"),
    }
}

fn call_conv_number(c: PInvokeCallConv) -> u8 {
    match c {
        PInvokeCallConv::Unspecified => 0,
        PInvokeCallConv::Winapi => 1,
        PInvokeCallConv::Cdecl => 2,
        PInvokeCallConv::Stdcall => 3,
        PInvokeCallConv::Thiscall => 4,
        PInvokeCallConv::Fastcall => 5,
        PInvokeCallConv::Other(n) => n,
        other => panic!("{other:?}"),
    }
}

fn layout_number(k: LayoutKind) -> u8 {
    match k {
        LayoutKind::Auto => 0,
        LayoutKind::Sequential => 1,
        LayoutKind::Explicit => 2,
        LayoutKind::Invalid => 3,
        other => panic!("{other:?}"),
    }
}

/// How many boxed values nest in a value.
fn boxing_depth(value: &AttrValue) -> usize {
    match value {
        AttrValue::Boxed(inner) => 1 + boxing_depth(&inner.value),
        AttrValue::Array(Some(elements)) => elements.iter().map(boxing_depth).max().unwrap_or(0),
        _ => 0,
    }
}

/// What the interop legs measured on rdex's side.
#[derive(Debug, Default)]
struct InteropStats {
    /// The longest custom-attribute value blob, and where.
    longest_attribute: (usize, String),
    /// The longest `Constant` blob, and where.
    longest_constant: (usize, String),
    /// The deepest boxing, and where.
    deepest_boxing: (usize, String),
    /// Values decoded with a `non_canonical` place or bytes after them.
    non_canonical: u64,
    /// `InteropTables::departures`, summed.
    departures: u64,
    /// Per (file name, attribute type name): decoded, refused, unresolved.
    attributes: BTreeMap<(String, String), [u64; 3]>,
    /// `ImplMap` rows with `SupportsLastError`, per file name.
    last_error: BTreeMap<String, u64>,
    /// Per file name: rdex's `ImplMap`, `ClassLayout`, `FieldLayout` and
    /// `Constant` rows.
    rows: BTreeMap<String, [u64; 4]>,
    /// Per (file name, attribute type name): the distinct parents the
    /// attribute stands on (review M4: instances against fields).
    parents: BTreeMap<(String, String), std::collections::BTreeSet<Token>>,
}

/// The attribute type a constructor belongs to, by its simple name.
fn attribute_type_name(image: &ManagedImage, owners: &[usize], ctor: Token) -> String {
    let rid = ctor.rid() as usize;
    match ctor.table() {
        table::METHOD_DEF => owners
            .get(rid.wrapping_sub(1))
            .map_or("?".to_string(), |&t| image.types[t].name.clone()),
        table::MEMBER_REF => {
            let Some(r) = image.member_refs.get(rid.wrapping_sub(1)) else {
                return "?".to_string();
            };
            let parent = r.parent;
            match parent.table() {
                table::TYPE_REF => image
                    .type_refs
                    .get((parent.rid() as usize).wrapping_sub(1))
                    .map_or("?".to_string(), |t| t.name.clone()),
                table::TYPE_DEF => image
                    .type_def(parent)
                    .map_or("?".to_string(), |t| t.name.clone()),
                table::TYPE_SPEC => "(generic)".to_string(),
                _ => "?".to_string(),
            }
        }
        _ => "?".to_string(),
    }
}

/// rdex's `--interop` answer for one file.
fn rdex_interop_lines(bytes: &[u8], enums: &Enums, stats: &mut InteropStats, path: &str) -> Answer {
    let image = match read_managed_image(bytes) {
        Ok(None) => return Answer::Native,
        Ok(Some(image)) => image,
        Err(error) => return Answer::Refused(format!("{} {error}", error.code())),
    };
    let specs = match rdex::clr_metadata::read_type_specs(bytes) {
        Ok(Some(specs)) => specs,
        Ok(None) => return Answer::Native,
        Err(error) => return Answer::Refused(format!("{} {error}", error.code())),
    };
    let tables: InteropTables = match interop::read_interop(bytes, &ClrReadLimits::new()) {
        Ok(Some(tables)) => tables,
        Ok(None) => return Answer::Native,
        Err(error) => return Answer::Refused(format!("{} {error}", error.code())),
    };
    Answer::Lines(interop_lines(&image, &specs, &tables, enums, stats, path))
}

/// The `--interop` lines of one read image: rdex's answer in `srm_dump.cs`'s
/// text. A withheld entry (`InteropTables::withheld`) is printed as SRM
/// answers the same lookup where the two agree — a `ClassSize` past
/// `i32::MAX` as `refused` (`GetLayout` throws), an `Offset` past it as `-1`
/// (`GetOffset` answers "no offset", measured by the hostile-image leg) —
/// and a key two rows name as `withheld`, where SRM's binary search answers
/// one of the rows: the hostile-image leg pins each such line by name.
fn interop_lines(
    image: &ManagedImage,
    specs: &[rdex::clr_metadata::ManagedTypeSpec],
    tables: &InteropTables,
    enums: &Enums,
    stats: &mut InteropStats,
    path: &str,
) -> Vec<String> {
    let file = Path::new(path)
        .file_name()
        .map_or(path.to_string(), |n| n.to_string_lossy().into_owned());
    stats.departures += tables.departures.len() as u64;
    stats.rows.insert(
        file.clone(),
        [
            tables.impl_maps.len() as u64,
            tables.class_layouts.len() as u64,
            tables.field_layouts.len() as u64,
            tables.constants.len() as u64,
        ],
    );
    let mut lines = Vec::new();
    for m in &tables.module_refs {
        // A name past the heap: SRM's `GetString` of it throws, and the
        // helper prints the row `refused` (task FUZZ fix round 1, M2).
        let name = if m.name_not_in_heap.is_some() {
            "refused".to_string()
        } else {
            esc(&m.name)
        };
        lines.push(format!("moduleref\t{}\t{name}", tok(Some(m.token))));
    }
    let default_of = |parent: Token| match tables.constant_of(parent) {
        InteropEntry::Row(c) => tok(Some(c.token)),
        InteropEntry::Absent => tok(None),
        InteropEntry::Withheld(_) => "withheld".to_string(),
    };
    for ty in &image.types {
        let layout = match tables.layout_of(ty.token) {
            InteropEntry::Row(l) => format!("{}\t{}", l.packing_size, l.class_size),
            InteropEntry::Absent => "0\t0".to_string(),
            InteropEntry::Withheld(InteropDeparture::ValueOutOfRange { .. }) => {
                "refused".to_string()
            }
            InteropEntry::Withheld(_) => "withheld".to_string(),
        };
        lines.push(format!(
            "layout\t{}\t{layout}\t{}",
            tok(Some(ty.token)),
            layout_number(ty.layout_kind())
        ));
        for f in &ty.fields {
            let offset = match tables.offset_of(f.token) {
                InteropEntry::Row(l) => l.offset.to_string(),
                InteropEntry::Absent => "-1".to_string(),
                InteropEntry::Withheld(InteropDeparture::ValueOutOfRange { .. }) => {
                    "-1".to_string()
                }
                InteropEntry::Withheld(_) => "withheld".to_string(),
            };
            lines.push(format!("offset\t{}\t{offset}", tok(Some(f.token))));
            lines.push(format!(
                "fdefault\t{}\t{}",
                tok(Some(f.token)),
                default_of(f.token)
            ));
        }
        for m in &ty.methods {
            let import = tables.import_of(m.token);
            match import {
                // SRM answers the row and throws naming its module (task
                // FUZZ): the helper prints that lookup `refused`.
                InteropEntry::Withheld(
                    InteropDeparture::ImportScopeOutOfRange { .. }
                    | InteropDeparture::ImportNameNotInHeap { .. }
                    | InteropDeparture::ImportModuleNameNotInHeap { .. },
                ) => {
                    lines.push(format!("import\t{}\trefused", tok(Some(m.token))));
                }
                InteropEntry::Withheld(_) => {
                    lines.push(format!("import\t{}\twithheld", tok(Some(m.token))));
                }
                _ => {}
            }
            if let InteropEntry::Row(row) = import
                && !(row.flags == 0 && row.import_name.is_empty() && row.module.is_nil())
            {
                if row.supports_last_error() {
                    *stats.last_error.entry(file.clone()).or_default() += 1;
                }
                let module = if row.module.is_nil() {
                    "-".to_string()
                } else {
                    tables
                        .module_ref(row.module)
                        .map_or("?".to_string(), |r| esc(&r.name))
                };
                lines.push(format!(
                    "import\t{}\t{:04X}\t{}\t{}\t{module}\tes={},cs={},bf={},tu={},sle={},cc={}",
                    tok(Some(m.token)),
                    row.flags,
                    esc(&row.import_name),
                    tok(Some(row.module)),
                    bit(row.exact_spelling()),
                    char_set_number(row.char_set()),
                    switch_number(row.best_fit()),
                    switch_number(row.throw_on_unmappable()),
                    bit(row.supports_last_error()),
                    call_conv_number(row.calling_convention()),
                ));
            }
            for p in &m.params {
                lines.push(format!(
                    "pflags\t{}\t{}\t{:04X}\tin={},out={},opt={},def={},fm={}",
                    tok(Some(p.token)),
                    p.sequence,
                    p.flags,
                    bit(p.is_in()),
                    bit(p.is_out()),
                    bit(p.is_optional()),
                    bit(p.has_default()),
                    bit(p.has_field_marshal()),
                ));
                lines.push(format!(
                    "pdefault\t{}\t{}",
                    tok(Some(p.token)),
                    default_of(p.token)
                ));
            }
        }
    }
    for c in &tables.constants {
        if c.value.len() > stats.longest_constant.0 {
            stats.longest_constant = (c.value.len(), path.to_string());
        }
        let decoded = c.decode();
        if decoded.as_ref().is_ok_and(|d| !d.is_canonical()) {
            stats.non_canonical += 1;
        }
        lines.push(format!(
            "constant\t{}\t{:02X}\t{}\t{}",
            tok(Some(c.token)),
            c.type_code,
            tok(Some(c.parent)),
            constant_text(&decoded)
        ));
    }
    let context = AttributeContext::new(image, specs);
    let mut owners = vec![0usize; image.methods().count()];
    for (index, ty) in image.types.iter().enumerate() {
        for m in &ty.methods {
            owners[m.token.rid() as usize - 1] = index;
        }
    }
    let mut types = PopulationTypes { image, enums };
    for a in &image.custom_attributes {
        if a.value.len() > stats.longest_attribute.0 {
            stats.longest_attribute = (a.value.len(), path.to_string());
        }
        let decoded = context.decode(a, &mut types);
        let name = attribute_type_name(image, &owners, a.constructor);
        stats
            .parents
            .entry((file.clone(), name.clone()))
            .or_default()
            .insert(a.parent);
        let slot = stats.attributes.entry((file.clone(), name)).or_default();
        match &decoded {
            Ok(d) => {
                slot[0] += 1;
                if !d.is_canonical() {
                    stats.non_canonical += 1;
                }
                let depth = d
                    .value
                    .fixed
                    .iter()
                    .map(|a| &a.value)
                    .chain(d.value.named.iter().map(|n| &n.arg.value))
                    .map(boxing_depth)
                    .max()
                    .unwrap_or(0);
                if depth > stats.deepest_boxing.0 {
                    stats.deepest_boxing = (depth, path.to_string());
                }
            }
            Err(AttrError::Unresolved { .. }) => slot[2] += 1,
            Err(_) => slot[1] += 1,
        }
        lines.push(format!(
            "cattr\t{}\t{}",
            tok(Some(a.token)),
            attribute_text(&decoded)
        ));
    }
    lines
}

/// What an interop leg found.
#[derive(Debug, Default)]
struct InteropTally {
    files: u64,
    managed: u64,
    native: u64,
    both_refused: u64,
    kinds: BTreeMap<String, Agreement>,
    /// Of the agreed lines, per kind, how many said `refused` or
    /// `unresolved` on both sides.
    refused_agreed: BTreeMap<String, u64>,
    disagreements: Vec<String>,
    disagreement_count: u64,
    /// SRM's lines, by (file name, kind), for the witnesses.
    kept: BTreeMap<String, Vec<String>>,
    stats: InteropStats,
    srm_version: String,
}

impl InteropTally {
    fn disagree(&mut self, what: String) {
        self.disagreement_count += 1;
        if self.disagreements.len() < disagreements_kept() {
            self.disagreements.push(what);
        }
    }

    fn agreed(&self, kind: &str) -> u64 {
        self.kinds.get(kind).map_or(0, |a| a.agreed)
    }
}

fn compare_interop_one(
    tally: &mut InteropTally,
    path: &str,
    srm: Answer,
    enums: &Enums,
    keep: bool,
) {
    tally.files += 1;
    let bytes = std::fs::read(path).unwrap_or_else(|error| panic!("reading {path}: {error}"));
    let mut stats = std::mem::take(&mut tally.stats);
    let rdex = rdex_interop_lines(&bytes, enums, &mut stats, path);
    tally.stats = stats;
    match (srm, rdex) {
        (Answer::Native, Answer::Native) => tally.native += 1,
        (Answer::Refused(_), Answer::Refused(_)) => tally.both_refused += 1,
        (Answer::Lines(srm), Answer::Lines(rdex)) => {
            tally.managed += 1;
            let mut srm_copies: BTreeMap<&str, i64> = BTreeMap::new();
            for line in &srm {
                *srm_copies.entry(line.as_str()).or_default() += 1;
            }
            let mut rdex_copies: BTreeMap<&str, i64> = BTreeMap::new();
            for line in &rdex {
                *rdex_copies.entry(line.as_str()).or_default() += 1;
            }
            for (line, &n) in &srm_copies {
                let shared = n.min(rdex_copies.get(line).copied().unwrap_or(0));
                if shared > 0 {
                    let kind = kind_of(line).to_string();
                    tally.kinds.entry(kind.clone()).or_default().agreed += shared as u64;
                    if line.ends_with("\trefused") || line.ends_with("\tunresolved") {
                        *tally.refused_agreed.entry(kind).or_default() += shared as u64;
                    }
                }
                let alone = n - rdex_copies.get(line).copied().unwrap_or(0);
                if alone > 0 {
                    tally
                        .kinds
                        .entry(kind_of(line).to_string())
                        .or_default()
                        .srm_only += alone as u64;
                    tally.disagree(format!("{path}: SRM only ({alone}x): {line}"));
                }
            }
            for (line, &n) in &rdex_copies {
                let alone = n - srm_copies.get(line).copied().unwrap_or(0);
                if alone > 0 {
                    tally
                        .kinds
                        .entry(kind_of(line).to_string())
                        .or_default()
                        .rdex_only += alone as u64;
                    tally.disagree(format!("{path}: rdex only ({alone}x): {line}"));
                }
            }
            if keep {
                let file = Path::new(path)
                    .file_name()
                    .map_or(path.to_string(), |n| n.to_string_lossy().into_owned());
                tally.kept.insert(file, srm);
            }
        }
        (srm, rdex) => {
            let (srm, rdex) = (describe(&srm), describe(&rdex));
            tally.disagree(format!("{path}: SRM answered {srm} and rdex {rdex}"));
        }
    }
}

/// Run the helper's `--interop` mode over `paths` (enums resolved from
/// `resolution` on both sides) and compare each assembly as it streams in.
fn compare_interop(
    helper: &clr_fixture::Helper,
    resolution: &[PathBuf],
    paths: &[PathBuf],
    keep: bool,
) -> InteropTally {
    let enums = population_enums(resolution);
    let out = helper.dump_interop(resolution, paths);
    let file = std::fs::File::open(&out)
        .unwrap_or_else(|error| panic!("opening {}: {error}", out.display()));
    let mut tally = InteropTally::default();
    let mut current: Option<(String, Option<Answer>, Vec<String>)> = None;
    for line in std::io::BufReader::new(file).lines() {
        let line = line.unwrap_or_else(|error| panic!("reading the SRM dump: {error}"));
        if let Some(version) = line.strip_prefix("srm\t") {
            tally.srm_version = version.to_string();
        } else if let Some(path) = line.strip_prefix("file\t") {
            current = Some((path.to_string(), None, Vec::new()));
        } else if line == "end" {
            let (path, answer, lines) = current.take().expect("an `end` after a `file`");
            compare_interop_one(
                &mut tally,
                &path,
                answer.unwrap_or(Answer::Lines(lines)),
                &enums,
                keep,
            );
        } else if let Some((_, answer, lines)) = current.as_mut() {
            if line == "native" {
                *answer = Some(Answer::Native);
            } else if let Some(why) = line.strip_prefix("refused\t") {
                *answer = Some(Answer::Refused(why.to_string()));
            } else {
                lines.push(line);
            }
        }
    }
    let _ = std::fs::remove_file(&out);
    assert_eq!(
        tally.files,
        paths.len() as u64,
        "the SRM interop dump covered {} of the {} assemblies asked for",
        tally.files,
        paths.len()
    );
    tally
}

fn interop_report(title: &str, tally: &InteropTally) -> String {
    let mut out = format!(
        "\n{title} — reference: System.Reflection.Metadata {} (GetImport, GetLayout, GetOffset, GetDefaultValue, Parameter.Attributes, ReadConstant, CustomAttribute.DecodeValue; via srm_dump.cs --interop)\n  assemblies: {} ({} managed and compared, {} native to both, {} refused by both)\n  lines per kind (agreed / SRM only / rdex only; of the agreed, refused or unresolved by both):\n",
        tally.srm_version, tally.files, tally.managed, tally.native, tally.both_refused
    );
    for (kind, a) in &tally.kinds {
        let _ = writeln!(
            out,
            "    {kind:<10} {:>9} / {} / {}; refused or unresolved by both {}",
            a.agreed,
            a.srm_only,
            a.rdex_only,
            tally.refused_agreed.get(kind).copied().unwrap_or(0)
        );
    }
    let s = &tally.stats;
    let _ = writeln!(
        out,
        "  measured (rdex): longest attribute value blob {} bytes ({}), longest Constant blob {} bytes ({}), deepest boxing {} ({})\n  values decoded and not canonical: {}; interop departures: {}\n  ImplMap rows with SupportsLastError, per file: {:?}\n  rdex's ImplMap, ClassLayout, FieldLayout and Constant rows, per file: {}\n  disagreements: {}",
        s.longest_attribute.0,
        s.longest_attribute.1,
        s.longest_constant.0,
        s.longest_constant.1,
        s.deepest_boxing.0,
        s.deepest_boxing.1,
        s.non_canonical,
        s.departures,
        s.last_error,
        if s.rows.len() <= 8 {
            format!("{:?}", s.rows)
        } else {
            format!("{} files", s.rows.len())
        },
        tally.disagreement_count
    );
    for line in &tally.disagreements {
        let _ = writeln!(out, "    {line}");
    }
    out
}

/// The attribute tallies of one file: `name decoded/refused/unresolved`.
fn attribute_tallies(tally: &InteropTally, file: &str) -> String {
    let mut out = String::new();
    for ((f, name), [ok, refused, unresolved]) in &tally.stats.attributes {
        if f == file {
            let _ = writeln!(
                out,
                "    {name:<40} {ok:>7} decoded, {refused} refused, {unresolved} unresolved"
            );
        }
    }
    out
}

fn attributes_decoded(tally: &InteropTally, file: &str, name: &str) -> [u64; 3] {
    tally
        .stats
        .attributes
        .get(&(file.to_string(), name.to_string()))
        .copied()
        .unwrap_or_default()
}

/// The fixture's four builds, the signature fixture and the interop
/// fixture (`src/interop.cs`): every interop row and every value, line for
/// line, and the witnesses SRM printed for the shapes the fixture exists
/// to hold.
#[test]
fn every_interop_row_and_value_of_the_fixture_equals_the_hosts_reader() {
    let Some(helper) = helper_or_skip() else {
        return;
    };
    let mut paths = Vec::new();
    for variant in Variant::ALL {
        match clr_fixture::build(variant) {
            Ok(built) => paths.push(built.exe),
            Err(skip) => {
                skip.require(REQUIRE_CLR_ORACLE);
                return;
            }
        }
    }
    for built in [
        clr_fixture::build_signatures(),
        clr_fixture::build_interop(),
    ] {
        match built {
            Ok(built) => paths.push(built.exe),
            Err(skip) => {
                skip.require(REQUIRE_CLR_ORACLE);
                return;
            }
        }
    }
    let mut resolution = paths.clone();
    resolution.push(helper.corelib());
    let tally = compare_interop(&helper, &resolution, &paths, true);
    eprintln!(
        "{}{}",
        interop_report(
            "interop tables and values: the fixture's four variants, the signature fixture and the interop fixture",
            &tally
        ),
        attribute_tallies(&tally, "interop.dll")
    );
    assert_eq!(
        tally.disagreement_count, 0,
        "rdex's interop tables or values and SRM's disagree on the fixture; the lines are above"
    );
    assert_eq!(tally.managed, paths.len() as u64);
    assert_eq!(
        tally.stats.non_canonical, 0,
        "a compiled value rdex decoded is not canonical"
    );
    assert_eq!(
        tally.stats.departures, 0,
        "a compiled interop table departs from ECMA-335"
    );
    for kind in [
        "moduleref",
        "import",
        "layout",
        "offset",
        "fdefault",
        "pflags",
        "pdefault",
        "constant",
        "cattr",
    ] {
        assert!(tally.agreed(kind) > 0, "no {kind} line compared");
    }
    // No compiled value is refused or unresolved: the resolution list holds
    // every enum the fixture names.
    assert!(
        tally.refused_agreed.is_empty(),
        "values refused or unresolved by both: {:?}",
        tally.refused_agreed
    );
    // Witnesses: what SRM printed for the shapes `interop.cs` exists to
    // hold, so a helper that answers nothing, or answers every row alike,
    // cannot pass as agreement.
    let lines = tally
        .kept
        .get("interop.dll")
        .expect("the interop fixture's lines");
    for expected in [
        "\tCreateFileW\t1A000001\tkernel32.dll\tes=1,cs=2,bf=0,tu=0,sle=1,cc=1",
        "\tMessageBoxA\t1A000002\tuser32.dll\tes=0,cs=1,bf=2,tu=1,sle=0,cc=3",
        "\tThisCall\t1A000004\tthiscall.dll\tes=0,cs=0,bf=1,tu=2,sle=0,cc=4",
        "\t#5\t1A000001\tkernel32.dll\t",
        "\t128\t64\t1",
        "\t0\t2147483647\t1",
        "\t0\t12\t2",
        "\t2147483647",
        "\t0C\t04000050\tR4:FFC00000",
        "\tU16:006800E9006C006C006F0020D834DD1E",
        "\tU16:D8000078",
        "\t12\t04000056\tnull",
        "\tString=S:ends in NUL\\x00|",
        "\tszarray(Object)=[Int32=I4:1,String=S:a,String=null,name(Rdex.Interop.E1)=I1:1,szarray(Int32)=[Int32=I4:3],type=T:name(Rdex.Interop.E2)]|",
        "\tdef(02000002)=I1:-1;def(02000003)=U1:255;def(02000004)=I2:-300;def(02000005)=U2:65000;def(02000006)=I4:-2147483648;def(02000007)=U4:4294967295;def(02000008)=I8:-9223372036854775808;def(02000009)=U8:18446744073709551615;def(0200000A)=U4:2147483649;def(0200000C)=I2:7|",
        "|F:O:name(Rdex.Interop.E4)=U2:65000;F:Os:szarray(Object)=[szarray(name(Rdex.Interop.E1))=[name(Rdex.Interop.E1)=I1:1]]",
    ] {
        assert!(
            lines.iter().any(|l| l.contains(expected)),
            "SRM printed no line containing {expected:?}"
        );
    }
    // The three string lengths whose prefix is one, two and four bytes.
    for length in [127usize, 128, 16_384] {
        assert!(
            lines.iter().any(|l| l.starts_with("cattr\t")
                && l.ends_with('|')
                && l.split("String=S:")
                    .nth(1)
                    .is_some_and(|s| s.len() == length + 1)),
            "no attribute string of {length} characters"
        );
    }
}

/// Every managed assembly the host ships: every interop row and value,
/// line for line.
#[test]
fn every_interop_row_and_value_of_the_shipped_assemblies_equals_the_hosts_reader() {
    let Some(helper) = helper_or_skip() else {
        return;
    };
    let paths = shipped_assemblies();
    let mut resolution = paths.clone();
    resolution.push(helper.corelib());
    let tally = compare_interop(&helper, &resolution, &paths, false);
    eprintln!(
        "{}",
        interop_report(
            "interop tables and values: the host's shipped assemblies",
            &tally
        )
    );
    assert_eq!(
        tally.disagreement_count, 0,
        "rdex's interop tables or values and SRM's disagree on a shipped assembly; the lines are above"
    );
    assert_eq!(
        tally.stats.non_canonical, 0,
        "a compiled value rdex decoded is not canonical"
    );
    assert!(tally.managed >= 300, "{} managed assemblies", tally.managed);
    // Floors: this slice's first run (2026-09-27, this host: Framework 4.8
    // and .NET 10.0.12; the counts are in `SHIPPED_FLOORS`' doc), rounded
    // down to the thousand (the hundred below a thousand), so a runtime
    // update that drops a few members does not read as a defect and a
    // population that quietly shrinks does.
    for (kind, floor) in SHIPPED_FLOORS {
        assert!(
            tally.agreed(kind) >= *floor,
            "{} {kind} lines agreed, below the floor of {floor}: the population shrank",
            tally.agreed(kind)
        );
    }
}

/// Both pinned winmd files, opened through the store's verified `open`:
/// every interop row and value, line for line, with the counts exact (the
/// files are pinned by SHA-256) and the attributes the later slices read
/// counted per file.
#[test]
fn every_interop_row_and_value_of_the_pinned_winmd_files_equals_the_hosts_reader() {
    let Some(helper) = helper_or_skip() else {
        return;
    };
    let leg = "every_interop_row_and_value_of_the_pinned_winmd_files_equals_the_hosts_reader";
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("r9t2-winmd");
    std::fs::create_dir_all(&dir)
        .unwrap_or_else(|error| panic!("creating {}: {error}", dir.display()));
    let mut paths = Vec::new();
    for name in ["Windows.Win32.winmd", "Windows.Wdk.winmd"] {
        let Some(bytes) = win32_metadata::open_or_skip(leg, name) else {
            return;
        };
        let path = dir.join(name);
        std::fs::write(&path, &bytes)
            .unwrap_or_else(|error| panic!("writing {}: {error}", path.display()));
        paths.push(path);
    }
    let mut resolution = paths.clone();
    resolution.push(helper.corelib());
    let tally = compare_interop(&helper, &resolution, &paths, false);
    eprintln!(
        "{}\n  Windows.Win32.winmd attributes:\n{}  Windows.Wdk.winmd attributes:\n{}",
        interop_report("interop tables and values: the pinned winmd files", &tally),
        attribute_tallies(&tally, "Windows.Win32.winmd"),
        attribute_tallies(&tally, "Windows.Wdk.winmd"),
    );
    // Review M4: instances against the parents they stand on.
    for file in ["Windows.Win32.winmd", "Windows.Wdk.winmd"] {
        for name in ["NativeBitfieldAttribute", "SupportedArchitectureAttribute"] {
            let (all, methods, types) = parents_of(&tally, file, name);
            eprintln!(
                "  {file} {name}: {} instances on {all} distinct parents ({methods} methods, {types} types, {} others)",
                attributes_decoded(&tally, file, name)[0],
                all - methods - types
            );
        }
    }
    for (file, name, parents) in WINMD_PARENTS {
        assert_eq!(
            parents_of(&tally, file, name),
            *parents,
            "{name} on {file}: distinct parents, methods, types"
        );
    }
    assert_eq!(
        tally.disagreement_count, 0,
        "rdex's interop tables or values and SRM's disagree on a pinned winmd file; the lines are above"
    );
    assert_eq!(tally.managed, 2, "both winmd files are managed metadata");
    assert_eq!(tally.stats.non_canonical, 0);
    assert_eq!(tally.stats.departures, 0);
    for (kind, count) in WINMD_LINES {
        assert_eq!(
            tally.agreed(kind),
            *count,
            "{kind} lines of the pinned winmd files"
        );
    }
    for (file, name, counts) in WINMD_ATTRIBUTES {
        assert_eq!(
            attributes_decoded(&tally, file, name),
            *counts,
            "{name} on {file}: decoded, refused, unresolved"
        );
    }
    for (file, rows) in WINMD_ROWS {
        assert_eq!(
            tally.stats.rows.get(*file).copied(),
            Some(*rows),
            "{file}: ImplMap, ClassLayout, FieldLayout and Constant rows"
        );
    }
    for (file, count) in WINMD_LAST_ERROR {
        assert_eq!(
            tally.stats.last_error.get(*file).copied().unwrap_or(0),
            *count,
            "ImplMap rows with SupportsLastError in {file}"
        );
    }
}

// ---------------------------------------------------------------------------
// The value-blob leg: attribute values no compiler writes, in a metadata
// image SRM's own `MetadataBuilder` builds (`srm_dump.cs --attrblobs`)
// ---------------------------------------------------------------------------

/// `TypeRef` rows of the `--attrblobs` image (`AttrBlobsImage` in
/// `srm_dump.cs`), as `TypeDefOrRefEncoded` bytes.
const SYSTEM_TYPE: u32 = 1;
const E4_REF: u32 = 4;
const MISSING_REF: u32 = 5;
const ATTR_REF: u32 = 3;

/// The `TypeDef` row of the enum over element type `code` in the image
/// (`AttrBlobEnums`' order, from row 2); `E4Ref` (over `I2`) is row 16.
fn enum_row(code: u8) -> u32 {
    const ORDER: [u8; 14] = [
        0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x18,
    ];
    2 + ORDER
        .iter()
        .position(|&c| c == code)
        .expect("an enum of the image") as u32
}

fn enum_param(code: u8) -> Vec<u8> {
    cat(&[&[0x11], &enc_token(0, enum_row(code))])
}

fn ser(text: &[u8]) -> Vec<u8> {
    cat(&[&enc(text.len() as u32), text])
}

/// A `.ctor` of `params` returning void, `HASTHIS`.
fn ctor(params: &[Vec<u8>]) -> Vec<u8> {
    let mut out = vec![0x20];
    out.extend(enc(params.len() as u32));
    out.push(0x01);
    for p in params {
        out.extend_from_slice(p);
    }
    out
}

/// A value blob: the prolog, the fixed arguments, the named ones.
fn value(fixed: &[Vec<u8>], named: &[Vec<u8>]) -> Vec<u8> {
    let mut out = vec![1, 0];
    for f in fixed {
        out.extend_from_slice(f);
    }
    out.extend_from_slice(&(named.len() as u16).to_le_bytes());
    for n in named {
        out.extend_from_slice(n);
    }
    out
}

/// A named argument: kind (0x53 field, 0x54 property), type bytes, name,
/// value bytes.
fn named(kind: u8, ty: &[u8], name: &[u8], v: &[u8]) -> Vec<u8> {
    cat(&[&[kind], ty, &ser(name), v])
}

struct AttrCase {
    label: String,
    signature: Vec<u8>,
    value: Vec<u8>,
    spec: Option<Vec<u8>>,
    /// `Some(rule)`: SRM decodes and rdex refuses by this ceiling, on
    /// purpose.
    diverges_by: Option<&'static str>,
}

fn attr_case(label: impl Into<String>, signature: Vec<u8>, value: Vec<u8>) -> AttrCase {
    AttrCase {
        label: label.into(),
        signature,
        value,
        spec: None,
        diverges_by: None,
    }
}

/// One boxed level after another, `levels` in all, ending in a boxed int32
/// (an `object` constructor parameter's value).
fn boxed_nest(levels: usize) -> Vec<u8> {
    let mut v = Vec::new();
    for _ in 0..levels - 1 {
        v.extend_from_slice(&[0x1D, 0x51, 1, 0, 0, 0]);
    }
    v.extend_from_slice(&[0x08, 7, 0, 0, 0]);
    v
}

fn hand_attr_cases() -> Vec<AttrCase> {
    let mut cases = Vec::new();
    let one = |p: Vec<u8>| ctor(&[p]);
    // --- Every primitive, at its edges.
    for (label, code, bytes) in [
        ("bool false", 0x02u8, vec![0u8]),
        ("bool true", 0x02, vec![1]),
        ("bool byte 2", 0x02, vec![2]),
        ("bool byte 0xFF", 0x02, vec![0xFF]),
        (
            "char lone surrogate",
            0x03,
            0xD800u16.to_le_bytes().to_vec(),
        ),
        ("int8 min", 0x04, vec![0x80]),
        ("uint8 max", 0x05, vec![0xFF]),
        ("int16 min", 0x06, i16::MIN.to_le_bytes().to_vec()),
        ("uint16 max", 0x07, u16::MAX.to_le_bytes().to_vec()),
        ("int32 min", 0x08, i32::MIN.to_le_bytes().to_vec()),
        ("uint32 max", 0x09, u32::MAX.to_le_bytes().to_vec()),
        ("int64 min", 0x0A, i64::MIN.to_le_bytes().to_vec()),
        ("uint64 max", 0x0B, u64::MAX.to_le_bytes().to_vec()),
        (
            "float32 NaN with payload",
            0x0C,
            0x7FC0_0001u32.to_le_bytes().to_vec(),
        ),
        (
            "float64 negative zero",
            0x0D,
            (-0.0f64).to_bits().to_le_bytes().to_vec(),
        ),
    ] {
        cases.push(attr_case(
            label,
            one(vec![code]),
            value(std::slice::from_ref(&bytes), &[]),
        ));
        // Every prefix of it is refused by both.
        let full = value(&[bytes], &[]);
        for cut in 0..full.len() {
            cases.push(attr_case(
                format!("{label}, cut at {cut}"),
                one(vec![code]),
                full[..cut].to_vec(),
            ));
        }
    }
    // --- Strings: every length width, null, and each malformed first byte.
    let s = |len: usize| vec![b'q'; len];
    for (label, bytes) in [
        ("string empty", vec![0u8]),
        ("string null", vec![0xFF]),
        ("string of 127", ser(&s(127))),
        ("string of 128", ser(&s(128))),
        ("string of 0x3FFF", ser(&s(0x3FFF))),
        ("string of 0x4000", ser(&s(0x4000))),
        ("string length written wide", cat(&[&[0x80, 5], b"hello"])),
        (
            "string length in four bytes",
            cat(&[&[0xC0, 0, 0, 5], b"hello"]),
        ),
        (
            "string with invalid UTF-8",
            ser(&[b'a', 0xFF, 0xC3, b'b', 0xE2, 0x82]),
        ),
        ("string with NULs", ser(b"a\0b\0\0")),
        (
            "string of four-byte UTF-8",
            ser("\u{1D11E}\u{20AC}".as_bytes()),
        ),
        ("string first byte 0xE0", vec![0xE0, 0, 0, 0]),
        ("string first byte 0xFE", vec![0xFE]),
        ("string length truncated", vec![0x80]),
        ("string body truncated", vec![5, b'a']),
    ] {
        cases.push(attr_case(label, one(vec![0x0E]), value(&[bytes], &[])));
    }
    // --- Enums: every underlying type through a TypeDef, and a TypeRef.
    for (code, bytes) in [
        (0x02u8, vec![1u8]),
        (0x03, vec![0x41, 0]),
        (0x04, vec![0xFE]),
        (0x05, vec![0xFE]),
        (0x06, vec![0xFE, 0xFF]),
        (0x07, vec![0xFE, 0xFF]),
        (0x08, vec![0xFE, 0xFF, 0xFF, 0xFF]),
        (0x09, vec![0xFE, 0xFF, 0xFF, 0xFF]),
        (0x0A, vec![0xFE, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]),
        (0x0B, vec![0xFE, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]),
        (0x0C, vec![0, 0, 0x80, 0x3F]),
        (0x0D, vec![0, 0, 0, 0, 0, 0, 0xF0, 0x3F]),
        (0x0E, ser(b"an enum over string")),
        (0x18, vec![1, 0, 0, 0, 0, 0, 0, 0]),
    ] {
        cases.push(attr_case(
            format!("enum over 0x{code:02X}"),
            one(enum_param(code)),
            value(&[bytes], &[]),
        ));
    }
    cases.push(attr_case(
        "enum TypeRef resolved by name",
        one(cat(&[&[0x11], &enc_token(1, E4_REF)])),
        value(&[vec![0x34, 0x12]], &[]),
    ));
    cases.push(attr_case(
        "enum TypeRef resolved by nothing",
        one(cat(&[&[0x11], &enc_token(1, MISSING_REF)])),
        value(&[vec![0, 0, 0, 0]], &[]),
    ));
    cases.push(attr_case(
        "CLASS of a type that is no enum",
        one(cat(&[&[0x12], &enc_token(1, ATTR_REF)])),
        value(&[vec![0, 0, 0, 0]], &[]),
    ));
    cases.push(attr_case(
        "the <Module> TypeDef as an argument type",
        one(cat(&[&[0x11], &enc_token(0, 1)])),
        value(&[vec![0, 0, 0, 0]], &[]),
    ));
    // --- System.Type.
    for (label, bytes) in [
        ("Type by name", ser(b"System.Int32, System.Runtime")),
        ("Type null", vec![0xFF]),
        ("Type empty", vec![0]),
    ] {
        cases.push(attr_case(
            label,
            one(cat(&[&[0x12], &enc_token(1, SYSTEM_TYPE)])),
            value(&[bytes], &[]),
        ));
    }
    // --- Type tokens no argument can have.
    for (label, param) in [
        (
            "TypeSpec token after CLASS",
            cat(&[&[0x12], &enc_token(2, 1)]),
        ),
        ("nil TypeRef token", cat(&[&[0x12], &enc_token(1, 0)])),
        ("tag 3 token", cat(&[&[0x12], &enc_token(3, 1)])),
        (
            "TypeDef row past the table",
            cat(&[&[0x11], &enc_token(0, 0x7F)]),
        ),
        ("native int parameter", vec![0x18]),
        ("void parameter", vec![0x01]),
        ("typedref parameter", vec![0x16]),
        ("pointer parameter", vec![0x0F, 0x08]),
        (
            "modreq parameter",
            cat(&[&[0x1F], &enc_token(1, ATTR_REF), &[0x08]]),
        ),
        (
            "GENERICINST parameter",
            cat(&[&[0x15, 0x12], &enc_token(1, ATTR_REF), &[1, 0x08]]),
        ),
        ("MVAR parameter", vec![0x1E, 0]),
        ("sentinel parameter", vec![0x41, 0x08]),
        ("bad compressed type code", vec![0xFF]),
    ] {
        cases.push(attr_case(
            label,
            one(param),
            value(&[vec![0, 0, 0, 0]], &[]),
        ));
    }
    // The row past 24 bits: SRM ORs the high bits into the table byte and
    // reads TypeRef row 0x1000001 as row 1, `System.Type` here (measured;
    // the witness below) — rdex refuses by name, the rule T1's decoder has.
    cases.push(AttrCase {
        diverges_by: Some("TypeTokenRowOutOfRange(Signature)"),
        ..attr_case(
            "TypeRef row 0x1000001 (past 24 bits)",
            one(cat(&[&[0x12], &enc_token(1, 0x0100_0001)])),
            value(&[vec![0xFF]], &[]),
        )
    });
    // --- Boxed values.
    let object = || one(vec![0x1C]);
    for (label, boxed) in [
        ("boxed bool", vec![0x02, 1]),
        ("boxed char", vec![0x03, 0x41, 0]),
        ("boxed int8", vec![0x04, 0x80]),
        ("boxed uint64", cat(&[&[0x0B], &u64::MAX.to_le_bytes()])),
        ("boxed float64", cat(&[&[0x0D], &1.5f64.to_le_bytes()])),
        ("boxed string", cat(&[&[0x0E], &ser(b"boxed")])),
        ("boxed null string", vec![0x0E, 0xFF]),
        ("boxed Type", cat(&[&[0x50], &ser(b"System.String")])),
        (
            "boxed enum by name",
            cat(&[&[0x55], &ser(b"Rdex.E_08"), &[1, 0, 0, 0]]),
        ),
        (
            "boxed enum by name with an assembly",
            cat(&[
                &[0x55],
                &ser(b"Rdex.E_05, attrblobs, Version=1.0.0.0"),
                &[9],
            ]),
        ),
        (
            "boxed enum of no known name",
            cat(&[&[0x55], &ser(b"Rdex.Missing"), &[1, 0, 0, 0]]),
        ),
        ("boxed enum of a null name", vec![0x55, 0xFF, 1, 0, 0, 0]),
        (
            "boxed int32[]",
            cat(&[
                &[0x1D, 0x08, 2, 0, 0, 0],
                &1i32.to_le_bytes(),
                &2i32.to_le_bytes(),
            ]),
        ),
        (
            "boxed null int32[]",
            vec![0x1D, 0x08, 0xFF, 0xFF, 0xFF, 0xFF],
        ),
        (
            "boxed enum[] by name",
            cat(&[&[0x1D, 0x55], &ser(b"Rdex.E_06"), &[1, 0, 0, 0, 0xFF, 0x7F]]),
        ),
        (
            "boxed object[] of a boxed string",
            cat(&[&[0x1D, 0x51, 1, 0, 0, 0, 0x0E], &ser(b"in")]),
        ),
        ("boxed box", vec![0x51, 0x08, 1, 0, 0, 0]),
        ("boxed jagged array", vec![0x1D, 0x1D, 0x08, 0, 0, 0, 0]),
        ("boxed field kind", vec![0x53, 0]),
        ("boxed type code written wide", vec![0x80, 0x08, 5, 0, 0, 0]),
        ("boxed type code past a byte", vec![0x81, 0x08, 5, 0, 0, 0]),
        ("boxed native int", vec![0x18, 0, 0, 0, 0]),
    ] {
        cases.push(attr_case(label, object(), value(&[boxed], &[])));
    }
    cases.push(attr_case(
        format!("boxing {MAX_CLR_ATTR_DEPTH} deep"),
        object(),
        value(&[boxed_nest(MAX_CLR_ATTR_DEPTH)], &[]),
    ));
    cases.push(AttrCase {
        diverges_by: Some("DepthCeiling(Value)"),
        ..attr_case(
            format!("boxing {} deep", MAX_CLR_ATTR_DEPTH + 1),
            object(),
            value(&[boxed_nest(MAX_CLR_ATTR_DEPTH + 1)], &[]),
        )
    });
    // --- Arrays.
    let ints = || one(vec![0x1D, 0x08]);
    for (label, bytes) in [
        ("int32[] null", vec![0xFF, 0xFF, 0xFF, 0xFF]),
        ("int32[] empty", vec![0, 0, 0, 0]),
        (
            "int32[] of two",
            cat(&[&[2, 0, 0, 0], &7i32.to_le_bytes(), &(-7i32).to_le_bytes()]),
        ),
        ("int32[] of length -2", vec![0xFE, 0xFF, 0xFF, 0xFF]),
        ("int32[] longer than the blob", vec![9, 0, 0, 0, 1, 0, 0, 0]),
        ("int32[] of length 0x7FFFFFFF", vec![0xFF, 0xFF, 0xFF, 0x7F]),
        ("int32[] length truncated", vec![1, 0]),
    ] {
        cases.push(attr_case(label, ints(), value(&[bytes], &[])));
    }
    cases.push(attr_case(
        "enum[] through a TypeDef",
        one(cat(&[&[0x1D], &enum_param(0x06)])),
        value(&[vec![2, 0, 0, 0, 1, 0, 0xFF, 0xFF]], &[]),
    ));
    cases.push(attr_case(
        "string[] with a null",
        one(vec![0x1D, 0x0E]),
        value(&[cat(&[&[3, 0, 0, 0], &ser(b"a"), &[0xFF], &[0]])], &[]),
    ));
    cases.push(attr_case(
        "object[] of mixed boxes",
        one(vec![0x1D, 0x1C]),
        value(
            &[cat(&[
                &[3, 0, 0, 0, 0x08, 1, 0, 0, 0, 0x0E, 0xFF, 0x50],
                &ser(b"T"),
            ])],
            &[],
        ),
    ));
    cases.push(attr_case(
        "Type[]",
        one(cat(&[&[0x1D, 0x12], &enc_token(1, SYSTEM_TYPE)])),
        value(&[cat(&[&[2, 0, 0, 0], &ser(b"X"), &[0xFF]])], &[]),
    ));
    cases.push(attr_case(
        "jagged int32[][] parameter",
        one(vec![0x1D, 0x1D, 0x08]),
        value(&[vec![0, 0, 0, 0]], &[]),
    ));
    // --- Named arguments.
    let none = || ctor(&[]);
    for (label, args) in [
        (
            "named int32 field",
            vec![named(0x53, &[0x08], b"F", &[5, 0, 0, 0])],
        ),
        (
            "named string property",
            vec![named(0x54, &[0x0E], b"P", &ser(b"v"))],
        ),
        (
            "named with a null name",
            vec![cat(&[&[0x53, 0x08, 0xFF], &[5, 0, 0, 0]])],
        ),
        (
            "named kind 0x52",
            vec![named(0x52, &[0x08], b"F", &[5, 0, 0, 0])],
        ),
        (
            "named kind written wide",
            vec![cat(&[&[0x80, 0x53, 0x08], &ser(b"F"), &[5, 0, 0, 0]])],
        ),
        (
            "named type written wide",
            vec![cat(&[&[0x53, 0x80, 0x08], &ser(b"F"), &[5, 0, 0, 0]])],
        ),
        (
            "named enum by name",
            vec![named(
                0x53,
                &cat(&[&[0x55], &ser(b"Rdex.E_0B")]),
                b"E",
                &u64::MAX.to_le_bytes(),
            )],
        ),
        (
            "named enum of no known name",
            vec![named(0x53, &cat(&[&[0x55], &ser(b"Nope")]), b"E", &[0])],
        ),
        (
            "named enum of a null name",
            vec![named(0x53, &[0x55, 0xFF], b"E", &[0])],
        ),
        (
            "named enum[] by name",
            vec![named(
                0x54,
                &cat(&[&[0x1D, 0x55], &ser(b"Rdex.E_04")]),
                b"Es",
                &[2, 0, 0, 0, 0x80, 0x7F],
            )],
        ),
        (
            "named jagged array",
            vec![named(0x53, &[0x1D, 0x1D, 0x08], b"J", &[0, 0, 0, 0])],
        ),
        (
            "named Type",
            vec![named(0x53, &[0x50], b"T", &ser(b"System.Object"))],
        ),
        ("named object", vec![named(0x53, &[0x51], b"O", &[0x02, 1])]),
        (
            "named object[]",
            vec![named(0x53, &[0x1D, 0x51], b"Os", &[1, 0, 0, 0, 0x04, 0xFF])],
        ),
        (
            "named type code 0x1C",
            vec![named(0x53, &[0x1C], b"O", &[0x02, 1])],
        ),
        (
            "named native int",
            vec![named(0x53, &[0x18], b"I", &[0, 0, 0, 0])],
        ),
        (
            "two named of each kind",
            vec![
                named(0x53, &[0x02], b"A", &[1]),
                named(0x54, &[0x0C], b"B", &1.0f32.to_le_bytes()),
            ],
        ),
    ] {
        cases.push(attr_case(label, none(), value(&[], &args)));
    }
    // The named count claims two and the blob holds one; a missing count;
    // a byte after the value.
    cases.push(attr_case(
        "named count past the blob",
        none(),
        cat(&[&[1, 0, 2, 0], &named(0x53, &[0x08], b"F", &[5, 0, 0, 0])]),
    ));
    cases.push(attr_case("no named count", none(), vec![1, 0]));
    cases.push(attr_case(
        "a named count of one byte",
        none(),
        vec![1, 0, 0],
    ));
    cases.push(attr_case(
        "a byte after the value",
        none(),
        vec![1, 0, 0, 0, 0x5A],
    ));
    // --- The prolog and the constructor.
    cases.push(attr_case("prolog 0x0002", none(), vec![2, 0, 0, 0]));
    cases.push(attr_case("prolog 0x0100", none(), vec![0, 1, 0, 0]));
    cases.push(attr_case("empty value blob", none(), vec![]));
    for (label, signature) in [
        ("static constructor header", vec![0x00, 0, 1]),
        ("explicit-this header", vec![0x60, 0, 1]),
        ("unmanaged header", vec![0x29, 0, 1]),
        ("vararg header", vec![0x25, 0, 1]),
        ("generic header", vec![0x30, 1, 0, 1]),
        ("field header", vec![0x06, 0x08]),
        ("property header", vec![0x28, 0, 1]),
        ("header kind 0x0A", vec![0x2A, 0, 1]),
        ("returns int32", vec![0x20, 0, 0x08]),
        ("returns void written wide", vec![0x20, 0, 0x80, 0x01]),
        (
            "returns a modreq void",
            cat(&[&[0x20, 0, 0x1F], &enc_token(1, ATTR_REF), &[0x01]]),
        ),
        ("empty signature", vec![]),
        ("signature ends at the count", vec![0x20]),
        ("parameter count past the signature", vec![0x20, 2, 1, 0x08]),
    ] {
        cases.push(attr_case(label, signature, value(&[], &[])));
    }
    // The parameter ceiling at its edge: 1,024 bools, and 1,025.
    let bools = |n: usize| {
        let mut sig = vec![0x20];
        sig.extend(enc(n as u32));
        sig.push(1);
        sig.extend(std::iter::repeat_n(0x02, n));
        sig
    };
    cases.push(attr_case(
        "1024 parameters",
        bools(1024),
        value(&[vec![0; 1024]], &[]),
    ));
    cases.push(AttrCase {
        diverges_by: Some("ParamsCeiling"),
        ..attr_case("1025 parameters", bools(1025), value(&[vec![0; 1025]], &[]))
    });
    // The value ceiling at its edge: a blob of exactly MAX_CLR_ATTR_BLOB_BYTES
    // (a byte array filling it), and one byte more.
    let filled = |len: usize| {
        let elements = len - 2 - 4 - 2;
        value(
            &[cat(&[
                &(elements as u32).to_le_bytes(),
                &vec![0x2A; elements],
            ])],
            &[],
        )
    };
    cases.push(attr_case(
        "value blob at MAX_CLR_ATTR_BLOB_BYTES",
        one(vec![0x1D, 0x05]),
        filled(MAX_CLR_ATTR_BLOB_BYTES),
    ));
    cases.push(AttrCase {
        diverges_by: Some("BlobCeiling(Value)"),
        ..attr_case(
            "value blob one past MAX_CLR_ATTR_BLOB_BYTES",
            one(vec![0x1D, 0x05]),
            filled(MAX_CLR_ATTR_BLOB_BYTES + 1),
        )
    });
    // The three stricter places a ceiling fires outside the value blob
    // (fix round 1, review M7), each pinned: a constructor signature and a
    // generic TypeSpec longer than MAX_CLR_SIG_BYTES (SRM reads what it
    // needs and ignores the bytes after), and a type skipped in a generic
    // context nested past MAX_CLR_SIG_DEPTH (SRM's `SkipType` recurses).
    let junk = vec![0u8; rdex::limits::MAX_CLR_SIG_BYTES];
    cases.push(AttrCase {
        diverges_by: Some("BlobCeiling(Signature)"),
        ..attr_case(
            "constructor signature past MAX_CLR_SIG_BYTES",
            cat(&[&ctor(&[]), &junk]),
            value(&[], &[]),
        )
    });
    cases.push(AttrCase {
        spec: Some(cat(&[
            &[0x15, 0x12],
            &enc_token(1, ATTR_REF),
            &[2, 0x08, 0x0E],
            &junk,
        ])),
        diverges_by: Some("BlobCeiling(GenericContext)"),
        ..attr_case(
            "generic TypeSpec past MAX_CLR_SIG_BYTES",
            one(vec![0x13, 0]),
            value(&[vec![7, 0, 0, 0]], &[]),
        )
    });
    let deep = |levels: usize| {
        let mut spec = cat(&[&[0x15, 0x12], &enc_token(1, ATTR_REF), &[2]]);
        spec.extend(std::iter::repeat_n(0x0F, levels));
        spec.extend_from_slice(&[0x08, 0x08]);
        spec
    };
    cases.push(AttrCase {
        spec: Some(deep(MAX_CLR_SIG_DEPTH - 1)),
        ..attr_case(
            format!("VAR 1 after a type {MAX_CLR_SIG_DEPTH} levels deep"),
            one(vec![0x13, 1]),
            value(&[vec![9, 0, 0, 0]], &[]),
        )
    });
    cases.push(AttrCase {
        spec: Some(deep(MAX_CLR_SIG_DEPTH)),
        diverges_by: Some("DepthCeiling(GenericContext)"),
        ..attr_case(
            format!("VAR 1 after a type {} levels deep", MAX_CLR_SIG_DEPTH + 1),
            one(vec![0x13, 1]),
            value(&[vec![9, 0, 0, 0]], &[]),
        )
    });
    // --- Generic attribute types: `Attr<int32, string>` and its kin.
    let generic = cat(&[&[0x15, 0x12], &enc_token(1, ATTR_REF), &[2, 0x08, 0x0E]]);
    for (label, spec, signature, v) in [
        (
            "VAR 0 of <int32, string>",
            generic.clone(),
            one(vec![0x13, 0]),
            vec![7, 0, 0, 0],
        ),
        (
            "VAR 1 of <int32, string>",
            generic.clone(),
            one(vec![0x13, 1]),
            ser(b"g"),
        ),
        (
            "VAR 2 of <int32, string>",
            generic.clone(),
            one(vec![0x13, 2]),
            vec![7, 0, 0, 0],
        ),
        (
            "SZARRAY VAR 0 of <int32, string>",
            generic.clone(),
            one(vec![0x1D, 0x13, 0]),
            vec![1, 0, 0, 0, 7, 0, 0, 0],
        ),
        (
            "no parameter of <int32, string>",
            generic.clone(),
            ctor(&[]),
            vec![],
        ),
        (
            "VAR 0 of a TypeSpec that is no GENERICINST",
            vec![0x08],
            one(vec![0x13, 0]),
            vec![7, 0, 0, 0],
        ),
        (
            "VAR 0 of GENERICINST of kind object",
            cat(&[&[0x15, 0x1C], &enc_token(1, ATTR_REF), &[1, 0x08]]),
            one(vec![0x13, 0]),
            vec![7, 0, 0, 0],
        ),
        (
            "no parameter of GENERICINST of kind object",
            cat(&[&[0x15, 0x1C], &enc_token(1, ATTR_REF), &[1, 0x08]]),
            ctor(&[]),
            vec![],
        ),
        (
            "VAR 0 of <System.Type>",
            cat(&[
                &[0x15, 0x12],
                &enc_token(1, ATTR_REF),
                &[1, 0x12],
                &enc_token(1, SYSTEM_TYPE),
            ]),
            one(vec![0x13, 0]),
            ser(b"System.Int32"),
        ),
        (
            "VAR 0 of <enum over int16>",
            cat(&[
                &[0x15, 0x12],
                &enc_token(1, ATTR_REF),
                &[1],
                &enum_param(0x06),
            ]),
            one(vec![0x13, 0]),
            vec![0xFF, 0x7F],
        ),
        (
            "VAR 1 of <int32[], bool>",
            cat(&[
                &[0x15, 0x12],
                &enc_token(1, ATTR_REF),
                &[2, 0x1D, 0x08, 0x02],
            ]),
            one(vec![0x13, 1]),
            vec![1],
        ),
        (
            "VAR 0 of <int32[]>",
            cat(&[&[0x15, 0x12], &enc_token(1, ATTR_REF), &[1, 0x1D, 0x08]]),
            one(vec![0x13, 0]),
            vec![1, 0, 0, 0, 3, 0, 0, 0],
        ),
        (
            "SZARRAY VAR 0 of <int32[]>",
            cat(&[&[0x15, 0x12], &enc_token(1, ATTR_REF), &[1, 0x1D, 0x08]]),
            one(vec![0x1D, 0x13, 0]),
            vec![0, 0, 0, 0],
        ),
        (
            "VAR 0 of <VAR 0>",
            cat(&[&[0x15, 0x12], &enc_token(1, ATTR_REF), &[1, 0x13, 0]]),
            one(vec![0x13, 0]),
            vec![0, 0, 0, 0],
        ),
        (
            "VAR 1 of <PTR int32, bool>",
            cat(&[
                &[0x15, 0x12],
                &enc_token(1, ATTR_REF),
                &[2, 0x0F, 0x08, 0x02],
            ]),
            one(vec![0x13, 1]),
            vec![1],
        ),
        (
            "VAR 1 of <System.Type, int32>",
            cat(&[
                &[0x15, 0x12],
                &enc_token(1, ATTR_REF),
                &[2, 0x12],
                &enc_token(1, SYSTEM_TYPE),
                &[0x08],
            ]),
            one(vec![0x13, 1]),
            vec![9, 0, 0, 0],
        ),
        (
            "VAR 1 of <enum over int16, int32>",
            cat(&[
                &[0x15, 0x12],
                &enc_token(1, ATTR_REF),
                &[2],
                &enum_param(0x06),
                &[0x08],
            ]),
            one(vec![0x13, 1]),
            vec![9, 0, 0, 0],
        ),
        (
            "VAR 1 of <GENERICINST, int32>",
            cat(&[
                &[0x15, 0x12],
                &enc_token(1, ATTR_REF),
                &[2, 0x15, 0x12],
                &enc_token(1, ATTR_REF),
                &[1, 0x08, 0x08],
            ]),
            one(vec![0x13, 1]),
            vec![9, 0, 0, 0],
        ),
        (
            "VAR 0 of GENERICINST with no count",
            cat(&[&[0x15, 0x12], &enc_token(1, ATTR_REF)]),
            one(vec![0x13, 0]),
            vec![1],
        ),
    ] {
        let fixed = if v.is_empty() { vec![] } else { vec![v] };
        cases.push(AttrCase {
            spec: Some(spec),
            ..attr_case(label, signature, value(&fixed, &[]))
        });
    }
    cases
}

/// Arguments generated from their types: a type from a palette, then a
/// value of it, and a quarter of the blobs damaged.
fn gen_attr_type(rng: &mut SplitMix, element: bool) -> (Vec<u8>, u8) {
    // (constructor parameter bytes, the value kind below)
    const PRIMITIVES: [u8; 13] = [
        0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E,
    ];
    match rng.below(if element { 5 } else { 6 }) {
        0 | 1 => {
            let code = rng.pick(&PRIMITIVES);
            (vec![code], code)
        }
        2 => {
            let code = rng.pick(&PRIMITIVES);
            (enum_param(code), code)
        }
        3 => (cat(&[&[0x12], &enc_token(1, SYSTEM_TYPE)]), 0x50),
        4 => (vec![0x1C], 0x51),
        _ => {
            let (inner, kind) = gen_attr_type(rng, true);
            (cat(&[&[0x1D], &inner]), 0x80 | kind)
        }
    }
}

fn gen_attr_value(rng: &mut SplitMix, kind: u8, depth: u32, out: &mut Vec<u8>) {
    let width = |k: u8| match k {
        0x02 | 0x04 | 0x05 => 1,
        0x03 | 0x06 | 0x07 => 2,
        0x08 | 0x09 | 0x0C => 4,
        _ => 8,
    };
    match kind {
        0x0E | 0x50 => match rng.below(6) {
            0 => out.push(0xFF),
            1 => out.extend(ser(&vec![b'w'; rng.pick(&[127usize, 128, 300])])),
            _ => {
                let len = rng.below(6) as usize;
                let text: Vec<u8> = (0..len).map(|_| b'a' + rng.below(26) as u8).collect();
                out.extend(ser(&text));
            }
        },
        0x51 => {
            // A boxed value: a named-argument type code, then its value.
            let inner = if depth < 3 && rng.below(4) == 0 {
                0x80 | rng.pick(&[0x08u8, 0x0E, 0x51])
            } else {
                rng.pick(&[0x02u8, 0x03, 0x04, 0x08, 0x0B, 0x0D, 0x0E, 0x50])
            };
            if inner & 0x80 != 0 {
                out.extend_from_slice(&[0x1D, inner & 0x7F]);
            } else {
                out.push(inner);
            }
            gen_attr_value(rng, inner, depth + 1, out);
        }
        k if k & 0x80 != 0 => {
            if rng.below(8) == 0 {
                out.extend_from_slice(&[0xFF; 4]);
                return;
            }
            let count = rng.below(4) as u32;
            out.extend_from_slice(&count.to_le_bytes());
            for _ in 0..count {
                gen_attr_value(rng, k & 0x7F, depth, out);
            }
        }
        k => {
            for _ in 0..width(k) {
                out.push(rng.next() as u8);
            }
        }
    }
}

/// A named argument's type bytes for a kind: the serialization codes.
fn named_type_bytes(rng: &mut SplitMix, kind: u8) -> Vec<u8> {
    let element = |k: u8, rng: &mut SplitMix| -> Vec<u8> {
        match k {
            0x50 | 0x51 => vec![k],
            k if rng.below(3) == 0 && k != 0x0E => {
                let name = format!("Rdex.E_{k:02X}");
                cat(&[&[0x55], &ser(name.as_bytes())])
            }
            k => vec![k],
        }
    };
    if kind & 0x80 != 0 {
        cat(&[&[0x1D], &element(kind & 0x7F, rng)])
    } else {
        element(kind, rng)
    }
}

fn generated_attr_cases(seed: u64, count: usize) -> Vec<AttrCase> {
    let mut rng = SplitMix(seed);
    let mut cases = Vec::with_capacity(count);
    for index in 0..count {
        let params = rng.below(4) as usize;
        let mut types = Vec::new();
        let mut fixed = Vec::new();
        let mut has_array = false;
        for _ in 0..params {
            let (param, kind) = gen_attr_type(&mut rng, false);
            has_array |= kind & 0x80 != 0 || kind == 0x51;
            let mut v = Vec::new();
            gen_attr_value(&mut rng, kind, 0, &mut v);
            types.push(param);
            fixed.push(v);
        }
        let mut nameds = Vec::new();
        for n in 0..rng.below(3) {
            let (_, kind) = gen_attr_type(&mut rng, false);
            has_array |= kind & 0x80 != 0 || kind == 0x51;
            let ty = named_type_bytes(&mut rng, kind);
            let mut v = Vec::new();
            gen_attr_value(&mut rng, kind, 0, &mut v);
            let name = format!("N{n}");
            nameds.push(named(
                if rng.below(2) == 0 { 0x53 } else { 0x54 },
                &ty,
                name.as_bytes(),
                &v,
            ));
        }
        let signature = ctor(&types);
        let mut blob = value(&fixed, &nameds);
        let mut label = format!("generated {index}");
        if rng.below(4) == 0 {
            // Damage: cut, append, or (with no array or box, whose counts a
            // replaced byte could make huge) replace a byte.
            match rng.below(3) {
                0 if blob.len() > 1 => {
                    let at = 1 + rng.below(blob.len() as u64 - 1) as usize;
                    blob.truncate(at);
                    label.push_str(", cut");
                }
                1 => {
                    for _ in 0..1 + rng.below(3) {
                        blob.push(rng.next() as u8);
                    }
                    label.push_str(", appended");
                }
                _ if !has_array && blob.len() > 2 => {
                    let at = 2 + rng.below(blob.len() as u64 - 2) as usize;
                    blob[at] = rng.next() as u8;
                    label.push_str(", replaced");
                }
                _ => {}
            }
        }
        cases.push(attr_case(label, signature, blob));
    }
    cases
}

/// The rule by which rdex is stricter than SRM on a value blob on purpose.
/// Keyed by the rule **and the blob it fires in** (fix round 1, review
/// M7), so each stricter behaviour is its own pinned case.
fn stricter_value_rule(error: &AttrError) -> Option<&'static str> {
    use rdex::clr_metadata::attributes::Blob as B;
    match error {
        AttrError::DepthCeiling { blob: B::Value, .. } => Some("DepthCeiling(Value)"),
        AttrError::DepthCeiling {
            blob: B::GenericContext,
            ..
        } => Some("DepthCeiling(GenericContext)"),
        AttrError::ParamsCeiling { .. } => Some("ParamsCeiling"),
        AttrError::BlobCeiling { blob: B::Value, .. } => Some("BlobCeiling(Value)"),
        AttrError::BlobCeiling {
            blob: B::Signature, ..
        } => Some("BlobCeiling(Signature)"),
        AttrError::BlobCeiling {
            blob: B::GenericContext,
            ..
        } => Some("BlobCeiling(GenericContext)"),
        AttrError::TypeTokenRowOutOfRange {
            blob: B::Signature, ..
        } => Some("TypeTokenRowOutOfRange(Signature)"),
        AttrError::TypeTokenRowOutOfRange { .. } => Some("TypeTokenRowOutOfRange(elsewhere)"),
        AttrError::DepthCeiling { .. } => Some("DepthCeiling(elsewhere)"),
        AttrError::BlobCeiling { .. } => Some("BlobCeiling(elsewhere)"),
        _ => None,
    }
}

/// Attribute values at every boundary — each primitive at its edges and cut
/// at every byte, strings at each length width and each malformed first
/// byte, every enum underlying type, boxed values of every kind and nested
/// to the ceiling, arrays, named arguments of each kind, constructor
/// headers and returns, generic attribute types — and 5,000 generated ones
/// (a quarter damaged), in one metadata image SRM's `MetadataBuilder`
/// builds: SRM's `DecodeValue` and rdex's decoder answer each alike, except
/// where rdex refuses by one of its three ceilings, which the hand-written
/// cases show one by one.
#[test]
fn attribute_values_at_every_boundary_decode_as_the_hosts_decoder_does() {
    let Some(helper) = helper_or_skip() else {
        return;
    };
    let hand = hand_attr_cases();
    let hand_count = hand.len();
    let mut cases = hand;
    cases.extend(generated_attr_cases(0x5239_5432_4154_5452, 5_000));
    let input: Vec<clr_fixture::AttrBlobCase> = cases
        .iter()
        .map(|c| (c.signature.clone(), c.value.clone(), c.spec.clone()))
        .collect();
    let (out, image_path) = helper.dump_attr_blobs(&input);
    let text = std::fs::read_to_string(&out)
        .unwrap_or_else(|error| panic!("reading {}: {error}", out.display()));
    let root = std::fs::read(&image_path)
        .unwrap_or_else(|error| panic!("reading {}: {error}", image_path.display()));
    let _ = std::fs::remove_file(&out);
    let _ = std::fs::remove_file(&image_path);
    let mut srm_version = String::new();
    let mut srm: Vec<Option<String>> = vec![None; cases.len()];
    for line in text.lines() {
        if let Some(version) = line.strip_prefix("srm\t") {
            srm_version = version.to_string();
            continue;
        }
        let mut parts = line.splitn(3, '\t');
        let (Some("cattr"), Some(token), Some(answer)) = (parts.next(), parts.next(), parts.next())
        else {
            panic!("an SRM attribute line out of format: {line:?}");
        };
        let row = u32::from_str_radix(token, 16).expect("a token") & 0x00FF_FFFF;
        srm[row as usize - 1] = Some(answer.to_string());
    }
    let image = rdex::clr_metadata::read_clr_metadata(&root)
        .unwrap_or_else(|error| panic!("rdex refuses the --attrblobs image: {error}"));
    let specs = rdex::clr_metadata::read_clr_type_specs(&root)
        .unwrap_or_else(|error| panic!("rdex refuses the --attrblobs image's TypeSpecs: {error}"));
    assert_eq!(
        image.custom_attributes.len(),
        cases.len(),
        "one attribute row per case"
    );
    let enums = LocalTypes::new(&image).enums().clone();
    let context = AttributeContext::new(&image, &specs);
    let mut types = PopulationTypes {
        image: &image,
        enums: &enums,
    };
    let mut decoded = 0u64;
    let mut refused = 0u64;
    let mut unresolved = 0u64;
    let mut stricter: BTreeMap<(&'static str, bool), u64> = BTreeMap::new();
    let mut disagreements = Vec::new();
    let mut rdex_answers = Vec::with_capacity(cases.len());
    for (index, c) in cases.iter().enumerate() {
        let attribute = &image.custom_attributes[index];
        assert_eq!(
            attribute.value, c.value,
            "{}: the row's value is the case's",
            c.label
        );
        let srm = srm[index]
            .as_deref()
            .unwrap_or_else(|| panic!("SRM gave no answer for {}", c.label));
        let result = context.decode(attribute, &mut types);
        let rdex = attribute_text(&result);
        let rule = result.as_ref().err().and_then(stricter_value_rule);
        let hand = index < hand_count;
        match (c.diverges_by, rdex == srm) {
            (None, true) => match srm {
                "refused" => refused += 1,
                "unresolved" => unresolved += 1,
                _ => decoded += 1,
            },
            (Some(expected), false)
                if rule == Some(expected) && srm != "refused" && !srm.starts_with("error") =>
            {
                *stricter.entry((expected, hand)).or_default() += 1;
            }
            _ => disagreements.push(format!(
                "{}: SRM {srm:?}, rdex {rdex:?}{}{} [signature {}; value {}{}]",
                c.label,
                result
                    .as_ref()
                    .err()
                    .map_or(String::new(), |e| format!(" ({e})")),
                c.diverges_by
                    .map_or(String::new(), |r| format!("; expected to diverge by {r}")),
                hex(&c.signature),
                hex(&c.value[..c.value.len().min(64)]),
                c.spec
                    .as_deref()
                    .map_or(String::new(), |s| format!("; TypeSpec {}", hex(s))),
            )),
        }
        rdex_answers.push(result);
    }
    let mut report = format!(
        "\nattribute value blobs — reference: System.Reflection.Metadata {srm_version} CustomAttribute.DecodeValue (via srm_dump.cs --attrblobs, one MetadataBuilder image)\n  values: {} ({hand_count} hand-written, {} generated)\n  equal answers: {decoded} decoded, {refused} refused by both, {unresolved} unresolved by both\n  rdex stricter by rule (SRM decodes, rdex refuses by name):\n",
        cases.len(),
        cases.len() - hand_count
    );
    for ((rule, hand), n) in &stricter {
        let _ = writeln!(
            report,
            "    {rule:<14} {n:>5} ({})",
            if *hand { "hand-written" } else { "generated" }
        );
    }
    let _ = writeln!(report, "  disagreements: {}", disagreements.len());
    for line in disagreements.iter().take(60) {
        let _ = writeln!(report, "    {line}");
    }
    eprintln!("{report}");
    assert!(
        disagreements.is_empty(),
        "rdex's value decoder and SRM's answer a value differently; the values are above"
    );
    for rule in [
        "DepthCeiling(Value)",
        "DepthCeiling(GenericContext)",
        "ParamsCeiling",
        "BlobCeiling(Value)",
        "BlobCeiling(Signature)",
        "BlobCeiling(GenericContext)",
        "TypeTokenRowOutOfRange(Signature)",
    ] {
        let shown = cases[..hand_count]
            .iter()
            .filter(|c| c.diverges_by == Some(rule))
            .count() as u64;
        assert!(shown > 0, "no hand-written case shows {rule}");
        assert_eq!(stricter.get(&(rule, true)).copied(), Some(shown), "{rule}");
    }
    assert!(
        stricter.keys().all(|(_, hand)| *hand),
        "a generated value diverged by a stricter rule: {stricter:?}"
    );
    // Where SRM is looser than ECMA-335, rdex agrees on the value and marks
    // the place; a canonical value is unmarked.
    for (label, marked) in [
        ("bool byte 2", true),
        ("bool byte 0xFF", true),
        ("bool true", false),
        ("boxed type code written wide", true),
        ("named kind written wide", true),
        ("named type written wide", true),
        ("returns void written wide", true),
        ("static constructor header", true),
        ("explicit-this header", true),
        ("a byte after the value", true),
        ("string length written wide", false),
        ("string with NULs", false),
        ("named int32 field", false),
    ] {
        let index = cases
            .iter()
            .position(|c| c.label == label)
            .unwrap_or_else(|| panic!("no case {label:?}"));
        let d = rdex_answers[index]
            .as_ref()
            .unwrap_or_else(|error| panic!("{label}: {error}"));
        assert_eq!(
            !d.is_canonical(),
            marked,
            "{label}: {:?}, trailing {}",
            d.non_canonical,
            d.trailing
        );
    }
    // Witnesses: SRM's own text for a few values, so a helper that decodes
    // nothing cannot pass as agreement.
    for (label, expected) in [
        ("enum over 0x0B", "def(0200000B)=U8:18446744073709551614|"),
        ("enum TypeRef resolved by name", "ref(01000004)=I2:4660|"),
        ("enum TypeRef resolved by nothing", "unresolved"),
        (
            "TypeRef row 0x1000001 (past 24 bits)",
            "ref(01000001)=null|",
        ),
        ("boxed enum by name", "name(Rdex.E_08)=I4:1|"),
        ("VAR 1 of <int32, string>", "String=S:g|"),
        ("string with NULs", "String=S:a\\x00b\\x00\\x00|"),
        (
            "string with invalid UTF-8",
            "String=S:a\u{FFFD}\u{FFFD}b\u{FFFD}|",
        ),
        (
            "named enum[] by name",
            "|P:Es:szarray(name(Rdex.E_04))=[name(Rdex.E_04)=I1:-128,name(Rdex.E_04)=I1:127]",
        ),
    ] {
        let index = cases
            .iter()
            .position(|c| c.label == label)
            .unwrap_or_else(|| panic!("no case {label:?}"));
        assert_eq!(srm[index].as_deref(), Some(expected), "{label}");
    }
    assert!(decoded > 2_000, "{decoded} decoded");
    assert!(refused > 500, "{refused} refused");
}

use rdex::limits::{MAX_CLR_ATTR_BLOB_BYTES, MAX_CLR_ATTR_DEPTH, MAX_CLR_SIG_DEPTH};

/// The shipped leg's floors per line kind: the first run (2026-09-27)
/// compared 267,486 `cattr`, 174,786 `constant`, 398,713 `fdefault` and
/// `offset`, 8,593 `import`, 74,507 `layout`, 605 `moduleref` and 797,914
/// `pdefault` and `pflags` lines, each rounded down here.
const SHIPPED_FLOORS: &[(&str, u64)] = &[
    ("cattr", 267_000),
    ("constant", 174_000),
    ("fdefault", 398_000),
    ("import", 8_000),
    ("layout", 74_000),
    ("moduleref", 600),
    ("offset", 398_000),
    ("pdefault", 797_000),
    ("pflags", 797_000),
];

/// The pinned winmd files' lines per kind, exact (first run, 2026-09-27;
/// the files are pinned by SHA-256).
const WINMD_LINES: &[(&str, u64)] = &[
    ("cattr", 156_509),
    ("constant", 164_549),
    ("fdefault", 266_670),
    ("import", 20_986),
    ("layout", 41_414),
    ("moduleref", 393),
    ("offset", 266_670),
    ("pdefault", 233_609),
    ("pflags", 233_609),
];

/// Per pinned file and attribute type: decoded, refused, unresolved, exact
/// (first run, 2026-09-27). These are the attributes the later slices read
/// (design §1, §2a): the Win32 file's `SupportedArchitecture` is the
/// design's 153 methods and 539 types, `DoesNotReturn` its 4 (T4 records
/// that its stream carries these same 4), `NativeTypedef` its 420, and
/// `NativeBitfield` counts instances — several on one storage field — as
/// the design's M5 asks. Every one decodes; none is refused or unresolved.
const WINMD_ATTRIBUTES: &[(&str, &str, [u64; 3])] = &[
    (
        "Windows.Win32.winmd",
        "SupportedArchitectureAttribute",
        [692, 0, 0],
    ),
    ("Windows.Win32.winmd", "DoesNotReturnAttribute", [4, 0, 0]),
    ("Windows.Win32.winmd", "NativeTypedefAttribute", [420, 0, 0]),
    ("Windows.Win32.winmd", "ConstAttribute", [21_464, 0, 0]),
    (
        "Windows.Win32.winmd",
        "NativeBitfieldAttribute",
        [2_747, 0, 0],
    ),
    (
        "Windows.Win32.winmd",
        "NativeArrayInfoAttribute",
        [5_350, 0, 0],
    ),
    ("Windows.Win32.winmd", "MemorySizeAttribute", [2_584, 0, 0]),
    ("Windows.Win32.winmd", "RetValAttribute", [8_859, 0, 0]),
    ("Windows.Win32.winmd", "ComOutPtrAttribute", [1_133, 0, 0]),
    ("Windows.Win32.winmd", "ReservedAttribute", [659, 0, 0]),
    ("Windows.Win32.winmd", "FreeWithAttribute", [14, 0, 0]),
    ("Windows.Win32.winmd", "DoNotReleaseAttribute", [15, 0, 0]),
    ("Windows.Win32.winmd", "FlexibleArrayAttribute", [903, 0, 0]),
    (
        "Windows.Win32.winmd",
        "NullNullTerminatedAttribute",
        [89, 0, 0],
    ),
    (
        "Windows.Win32.winmd",
        "NotNullTerminatedAttribute",
        [255, 0, 0],
    ),
    ("Windows.Win32.winmd", "RAIIFreeAttribute", [209, 0, 0]),
    (
        "Windows.Win32.winmd",
        "InvalidHandleValueAttribute",
        [398, 0, 0],
    ),
    ("Windows.Win32.winmd", "AlsoUsableForAttribute", [17, 0, 0]),
    ("Windows.Win32.winmd", "GuidAttribute", [16_316, 0, 0]),
    (
        "Windows.Win32.winmd",
        "UnmanagedFunctionPointerAttribute",
        [2_999, 0, 0],
    ),
    ("Windows.Win32.winmd", "FlagsAttribute", [892, 0, 0]),
    ("Windows.Win32.winmd", "AnsiAttribute", [3_023, 0, 0]),
    ("Windows.Win32.winmd", "UnicodeAttribute", [2_852, 0, 0]),
    (
        "Windows.Wdk.winmd",
        "SupportedArchitectureAttribute",
        [0, 0, 0],
    ),
    ("Windows.Wdk.winmd", "DoesNotReturnAttribute", [0, 0, 0]),
    ("Windows.Wdk.winmd", "NativeTypedefAttribute", [69, 0, 0]),
    ("Windows.Wdk.winmd", "ConstAttribute", [476, 0, 0]),
    (
        "Windows.Wdk.winmd",
        "NativeBitfieldAttribute",
        [2_142, 0, 0],
    ),
    ("Windows.Wdk.winmd", "NativeArrayInfoAttribute", [82, 0, 0]),
    ("Windows.Wdk.winmd", "MemorySizeAttribute", [350, 0, 0]),
    (
        "Windows.Wdk.winmd",
        "UnmanagedFunctionPointerAttribute",
        [910, 0, 0],
    ),
];

/// Per pinned file and attribute: its distinct parents, and how many of
/// them are methods and types (first run of fix round 1, review M4).
/// Measured: the Win32 file's 2,747 `NativeBitfield` attributes stand on
/// 600 storage fields — several bit-fields to a field, as design §1 says —
/// so "2,747 fields" in the design's §0 and §1 was a count of bit-fields;
/// the WDK's 2,142 stand on 353. `SupportedArchitecture`'s 692 are the
/// design's 153 methods and 539 types exactly.
const WINMD_PARENTS: &[(&str, &str, (usize, usize, usize))] = &[
    (
        "Windows.Win32.winmd",
        "NativeBitfieldAttribute",
        (600, 0, 0),
    ),
    (
        "Windows.Win32.winmd",
        "SupportedArchitectureAttribute",
        (692, 153, 539),
    ),
    ("Windows.Wdk.winmd", "NativeBitfieldAttribute", (353, 0, 0)),
    (
        "Windows.Wdk.winmd",
        "SupportedArchitectureAttribute",
        (0, 0, 0),
    ),
];

/// Per pinned file: `ImplMap`, `ClassLayout`, `FieldLayout` and `Constant`
/// rows, exact (first run, 2026-09-27). The Win32 file's first three are
/// the design's probe figures (§6's T2 row: 18,345, 1,250, 4,523).
const WINMD_ROWS: &[(&str, [u64; 4])] = &[
    ("Windows.Win32.winmd", [18_345, 1_250, 4_523, 156_755]),
    ("Windows.Wdk.winmd", [2_641, 285, 1_113, 7_794]),
];

/// Per pinned file: `ImplMap` rows with `SupportsLastError`, exact (first
/// run, 2026-09-27): what becomes `Prototype.set_last_error` (design §1).
const WINMD_LAST_ERROR: &[(&str, u64)] =
    &[("Windows.Win32.winmd", 3_302), ("Windows.Wdk.winmd", 0)];

/// The distinct parents of `name` on `file`, and how many are methods and
/// how many types.
fn parents_of(tally: &InteropTally, file: &str, name: &str) -> (usize, usize, usize) {
    tally
        .stats
        .parents
        .get(&(file.to_string(), name.to_string()))
        .map_or((0, 0, 0), |set| {
            (
                set.len(),
                set.iter()
                    .filter(|t| t.table() == table::METHOD_DEF)
                    .count(),
                set.iter().filter(|t| t.table() == table::TYPE_DEF).count(),
            )
        })
}

/// Interop rows ECMA-335 forbids, in one image SRM's own `MetadataBuilder`
/// writes (`srm_dump.cs --interophostile`; fix round 1, review M2): a type
/// named by two `ClassLayout` rows, a `ClassSize` past `i32::MAX`, a field
/// named by two `FieldLayout` rows, an `Offset` past `i32::MAX`, a field
/// named by two `Constant` rows and a method named by two `ImplMap` rows,
/// each beside a sound row of its table.
///
/// rdex withholds each entry by name and reads the rest; SRM answers per
/// lookup. Where both refuse or both answer "none" the lines are equal: the
/// `ClassSize` (`GetLayout` throws; rdex prints `refused`) and the `Offset`
/// (`GetOffset` answers -1, "no offset"; rdex prints `-1`). Where a key is
/// named twice, SRM's binary search answers one of the rows and rdex
/// `withheld`: each such line is a measured, named divergence, and the
/// witnesses record which row SRM chose.
#[test]
fn interop_rows_ecma_forbids_are_withheld_by_name_where_srm_answers_per_lookup() {
    let Some(helper) = helper_or_skip() else {
        return;
    };
    let (out, image_path) = helper.dump_interop_hostile();
    let text = std::fs::read_to_string(&out)
        .unwrap_or_else(|error| panic!("reading {}: {error}", out.display()));
    let root = std::fs::read(&image_path)
        .unwrap_or_else(|error| panic!("reading {}: {error}", image_path.display()));
    let _ = std::fs::remove_file(&out);
    let _ = std::fs::remove_file(&image_path);
    let srm: Vec<&str> = text.lines().filter(|l| !l.starts_with("srm\t")).collect();
    let image = rdex::clr_metadata::read_clr_metadata(&root)
        .unwrap_or_else(|error| panic!("rdex refuses the hostile image: {error}"));
    let specs = rdex::clr_metadata::read_clr_type_specs(&root).expect("its TypeSpecs");
    let tables = interop::read_clr_interop(&root, &ClrReadLimits::new())
        .unwrap_or_else(|error| panic!("rdex refuses the hostile image's interop tables: {error}"));
    let rdex = interop_lines(
        &image,
        &specs,
        &tables,
        &Enums::new(),
        &mut InteropStats::default(),
        "hostile.dll",
    );
    let key = |line: &str| -> String { line.split('\t').take(2).collect::<Vec<_>>().join("\t") };
    let srm_by_key: BTreeMap<String, &str> = srm.iter().map(|l| (key(l), *l)).collect();
    let mut equal = 0u64;
    let mut named = Vec::new();
    let mut disagreements = Vec::new();
    for line in &rdex {
        match srm_by_key.get(&key(line)) {
            Some(srm_line) if *srm_line == line.as_str() => equal += 1,
            Some(srm_line) if line.contains("\twithheld") => {
                named.push(format!("{line}  <-  SRM: {srm_line}"));
            }
            other => disagreements.push(format!("rdex {line:?}, SRM {other:?}")),
        }
    }
    for line in &srm {
        if !rdex.iter().any(|r| key(r) == key(line)) {
            disagreements.push(format!("SRM only: {line}"));
        }
    }
    eprintln!(
        "\ninterop rows ECMA-335 forbids (one MetadataBuilder image): {equal} lines equal; withheld by rdex where SRM answers one row, {}:\n    {}\n  rdex's diagnostics: {}\n  disagreements: {}\n    {}",
        named.len(),
        named.join("\n    "),
        tables.diagnostics,
        disagreements.len(),
        disagreements.join("\n    ")
    );
    assert!(
        disagreements.is_empty(),
        "the hostile image's lines disagree; they are above"
    );
    // The divergences, each named: the key two rows name, rdex's
    // `withheld`, and the row SRM's binary search chose (measured
    // 2026-09-27, SRM 10.0: the second ClassLayout, Constant and ImplMap
    // row, the first FieldLayout row — the choice is the search's, not the
    // file's, which is why rdex answers none of them).
    let mut expected = vec![
        "layout\t02000002\twithheld\t1  <-  SRM: layout\t02000002\t0\t8\t1",
        "offset\t04000002\twithheld  <-  SRM: offset\t04000002\t4",
        "fdefault\t04000004\twithheld  <-  SRM: fdefault\t04000004\t0B000002",
        "import\t06000001\twithheld  <-  SRM: import\t06000001\t0240\tSecond\t1A000001\thostile.dll\tes=0,cs=0,bf=0,tu=0,sle=1,cc=2",
    ];
    expected.sort_unstable();
    named.sort_unstable();
    assert_eq!(named, expected);
    // Where both answer alike: the size past i32::MAX refused by both, the
    // offset past it "none" to both, and every sound row equal.
    for line in [
        "layout\t02000003\trefused\t1",
        "offset\t04000001\t-1",
        "layout\t02000004\t4\t12\t1",
        "offset\t04000003\t8",
        "fdefault\t04000005\t0B000003",
    ] {
        assert!(rdex.iter().any(|l| l == line), "rdex printed no {line:?}");
        assert!(srm.contains(&line), "SRM printed no {line:?}");
    }
    assert!(
        rdex.iter()
            .any(|l| l.starts_with("import\t06000002\t0100\tSound"))
    );
    // Named: one PE0133 entry per table with a withheld key.
    assert_eq!(tables.diagnostics.len(), 4, "{}", tables.diagnostics);
    assert!(tables.diagnostics.iter().all(|d| d.code == "PE0133"));
}

// ===========================================================================
// Task FUZZ: the `clr_metadata` fuzz target's seeds and its batch oracle
// ===========================================================================

mod fuzz_oracles;

/// Where the `clr_metadata` target's committed seeds live.
fn fuzz_seed_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fuzz_seeds/clr_metadata")
}

/// The seeds of the `clr_metadata` fuzz target (task FUZZ), written to
/// `rdex/tests/fuzz_seeds/clr_metadata/`: each a bare metadata root, the target's
/// input.
///
/// * the fixture's `Small` build, the signature fixture and the interop
///   fixture (`csc` output, so an MVID and a timestamp change per build —
///   which is why this regenerates rather than compares);
/// * the odd-names copy of `Small` (non-UTF-8 and control characters in
///   names);
/// * the two images SRM's own `MetadataBuilder` writes for the value-blob
///   and hostile-interop legs — the value-blob image from its hand-written
///   cases of at most 64 bytes of value, signature and generic `TypeSpec`,
///   so the seed stays small;
/// * three slices of the pinned winmd files (`srm_dump.cs --slice`): the
///   Win32 `Foundation.Apis` class's first constants and P/Invokes, 24
///   Win32 types from the first explicit-layout struct, and 24 WDK types.
///
/// Run by hand after a change to the recipe:
/// `cargo test -p rdex --test clr_metadata_host_oracle bless_the_clr_metadata_fuzz_seeds -- --ignored --nocapture`.
#[test]
#[ignore = "writes rdex/tests/fuzz_seeds/clr_metadata; run by hand after a change to the seed recipe"]
fn bless_the_clr_metadata_fuzz_seeds() {
    let helper = clr_fixture::build_helper()
        .unwrap_or_else(|skip| panic!("the seeds need the SRM helper: {skip:?}"));
    let dir = fuzz_seed_dir();
    std::fs::create_dir_all(&dir)
        .unwrap_or_else(|error| panic!("creating {}: {error}", dir.display()));
    let root_of = |bytes: &[u8], what: &str| {
        fuzz_oracles::clr::root_of(bytes).unwrap_or_else(|| panic!("{what} has no metadata root"))
    };
    let mut seeds: Vec<(String, Vec<u8>)> = Vec::new();
    let small = clr_fixture::build(Variant::ALL[0])
        .unwrap_or_else(|skip| panic!("building Small: {skip:?}"))
        .bytes();
    seeds.push(("fixture-small".into(), root_of(&small, "Small")));
    seeds.push((
        "fixture-odd-names".into(),
        root_of(
            &clr_fixture::odd_names_fixture(&small),
            "the odd-names copy",
        ),
    ));
    let signatures = clr_fixture::build_signatures()
        .unwrap_or_else(|skip| panic!("building signatures.dll: {skip:?}"))
        .bytes();
    seeds.push((
        "fixture-signatures".into(),
        root_of(&signatures, "signatures.dll"),
    ));
    let interop = clr_fixture::build_interop()
        .unwrap_or_else(|skip| panic!("building interop.dll: {skip:?}"))
        .bytes();
    seeds.push(("fixture-interop".into(), root_of(&interop, "interop.dll")));
    let small_cases: Vec<clr_fixture::AttrBlobCase> = hand_attr_cases()
        .into_iter()
        .filter(|c| {
            c.value.len() <= 64
                && c.signature.len() <= 64
                && c.spec.as_ref().is_none_or(|s| s.len() <= 64)
        })
        .map(|c| (c.signature, c.value, c.spec))
        .collect();
    let (out, image) = helper.dump_attr_blobs(&small_cases);
    let _ = std::fs::remove_file(&out);
    seeds.push((
        "builder-attribute-values".into(),
        std::fs::read(&image).expect("the --attrblobs image"),
    ));
    let _ = std::fs::remove_file(&image);
    let (out, image) = helper.dump_interop_hostile();
    let _ = std::fs::remove_file(&out);
    seeds.push((
        "builder-interop-hostile".into(),
        std::fs::read(&image).expect("the --interophostile image"),
    ));
    let _ = std::fs::remove_file(&image);
    let store = Path::new(env!("CARGO_TARGET_TMPDIR")).join("fuzz-seeds-winmd");
    std::fs::create_dir_all(&store)
        .unwrap_or_else(|error| panic!("creating {}: {error}", store.display()));
    for (name, label) in [
        ("Windows.Win32.winmd", "win32"),
        ("Windows.Wdk.winmd", "wdk"),
    ] {
        let bytes = win32_metadata::open(name).unwrap_or_else(|missing| panic!("{missing}"));
        let path = store.join(name);
        std::fs::write(&path, &bytes)
            .unwrap_or_else(|error| panic!("writing {}: {error}", path.display()));
        let image = read_managed_image(&bytes)
            .expect("a pinned winmd reads")
            .expect("a pinned winmd is managed");
        let row_of = |pick: &dyn Fn(&rdex::clr_metadata::ManagedType) -> bool| {
            image
                .types
                .iter()
                .position(pick)
                .map(|i| i as u32 + 1)
                .unwrap_or_else(|| panic!("{name}: no type to slice from"))
        };
        if label == "win32" {
            let apis = row_of(&|t| t.namespace == "Windows.Win32.Foundation" && t.name == "Apis");
            seeds.push((
                "win32-foundation-apis".into(),
                helper.slice(&path, apis, 1, 48),
            ));
            // `ExplicitLayout` (0x10): a union, with its field offsets.
            let explicit = row_of(&|t| t.flags & 0x18 == 0x10);
            seeds.push((
                "win32-explicit-layout".into(),
                helper.slice(&path, explicit, 24, 8),
            ));
        } else {
            seeds.push(("wdk-first-types".into(), helper.slice(&path, 2, 24, 8)));
        }
    }
    let mut total = 0usize;
    for (name, root) in &seeds {
        // The readers only: this binary has no counting allocator, so the
        // memory half of the oracle is the replay's
        // (`every_clr_metadata_finding_and_seed_holds_to_its_oracle`, which
        // runs every seed written here through `clr::check`).
        let reading = fuzz_oracles::clr::read_all(&fuzz_oracles::clr::wrap(root));
        assert!(
            !reading.native && reading.rows > 0,
            "the seed {name} reads as no metadata: {reading:?}"
        );
        let path = dir.join(format!("{name}.root"));
        std::fs::write(&path, root)
            .unwrap_or_else(|error| panic!("writing {}: {error}", path.display()));
        total += root.len();
        eprintln!(
            "{name}: {} bytes, {} rows, {} values, refusals {:?}",
            root.len(),
            reading.rows,
            reading.values,
            reading.refusals
        );
    }
    eprintln!("{} seeds, {total} bytes", seeds.len());
}

/// Where one fuzz input came from, for the printout: its file.
struct FuzzInput {
    source: PathBuf,
    wrapped: PathBuf,
}

/// The variable naming the saved fuzz corpus directories (a path list) the
/// batch leg replays beside the committed inputs.
const FUZZ_CORPUS_ENV: &str = "RDEX_FUZZ_CORPUS";

/// The `clr_metadata` fuzz target's inputs this leg replays: every committed
/// seed and regression, and — when `RDEX_FUZZ_CORPUS` names directories —
/// every file in them (the corpus and the artifacts a fuzz run saved, which
/// are not committed).
fn fuzz_inputs() -> Vec<PathBuf> {
    let crate_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut dirs = vec![
        fuzz_seed_dir(),
        crate_dir.join("tests/fuzz_regressions/clr_metadata"),
    ];
    if let Some(extra) = std::env::var_os(FUZZ_CORPUS_ENV) {
        dirs.extend(std::env::split_paths(&extra).filter(|p| !p.as_os_str().is_empty()));
    }
    let mut paths = Vec::new();
    for dir in dirs {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        let mut found: Vec<PathBuf> = entries
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| p.is_file())
            .collect();
        found.sort();
        paths.extend(found);
    }
    paths
}

/// The differences between rdex and SRM this oracle names, each pinned by a
/// committed input under `tests/fuzz_regressions/clr_metadata/` or a seed,
/// and each recognised by re-reading rdex's own answer — never by the text
/// of the line alone. With no saved corpus, the batch leg asserts every one
/// of them is met, so a rule nothing exercises any more is noticed.
const NAMED_DIFFERENCES: &[&str] = &[
    DUPLICATE_KEY,
    NOT_SORTED,
    GENERIC_PARAM_NOT_SORTED,
    DEPRECATED_TABLES,
    EAGER_IMAGE_READ,
    STRICTER_IMAGE_RULE,
    INDIRECTION_TABLES,
    "TypeTokenRowOutOfRange",
    "TypeTokenRowOutOfRange(Signature)",
];

/// A key two interop rows name: rdex withholds it, SRM's binary search
/// answers one of the rows (R9 slice T2 fix round 1, M2; the four pinned in
/// `interop_rows_ecma_forbids_are_withheld_by_name_where_srm_answers_per_lookup`).
const DUPLICATE_KEY: &str = "a key two interop rows name, withheld (SRM answers one of the rows)";

/// An interop table not sorted by its key (T2's `InteropDeparture::NotSorted`,
/// recorded by rdex): rdex looks the key up in its own index; SRM
/// binary-searches the file's order, or — when the table's `Sorted` bit is
/// clear — refuses the image ("Metadata table X not sorted").
const NOT_SORTED: &str =
    "an interop table not sorted by its key (rdex's own index, SRM's binary search or refusal)";

/// A `GenericParam` table not sorted by `Owner` (ECMA-335 II.22.20): rdex
/// attaches every row to its owner; SRM's binary search finds only the run
/// it lands in, or — its `Sorted` bit clear — SRM refuses the image.
const GENERIC_PARAM_NOT_SORTED: &str =
    "GenericParam not sorted by Owner (rdex attaches every row, SRM's binary search does not)";

/// `Valid` lists one of the four deprecated tables (`AssemblyProcessor`,
/// `AssemblyOS`, `AssemblyRefProcessor`, `AssemblyRefOS`), which ECMA-335
/// II.22.4–7 has a reader ignore, and rdex does; SRM refuses the image
/// ("Unknown tables").
const DEPRECATED_TABLES: &str =
    "a deprecated table listed (ECMA-335: ignored, as rdex does; SRM refuses)";

/// rdex reads the image and the `TypeSpec` rows whole — every row, a result
/// complete or refused (task 12's rule, and slice T1's) — and refused one
/// for a row this leg's mode of SRM never reads; the leg whose SRM mode
/// reads every such row (the tables leg for the image, the signature leg
/// for the `TypeSpec` rows) is refused by both.
const EAGER_IMAGE_READ: &str = "rdex refuses a whole read; this mode of SRM never reads the bad row, and the SRM mode that reads every row refuses too";

/// rdex refuses the image by a structural rule SRM does not check: a nested
/// type's enclosing chain deeper than `MAX_CLR_NESTING_DEPTH` or a cycle
/// (every full name needs the chain), a `GenericParam` whose owner is no
/// row, or member rows before the first owner's list (task 12, each pinned
/// by `every_refusal_is_reached_on_a_mutated_fixture_and_named` or
/// `what_no_compiler_writes_is_refused_by_name_and_the_extra_data_word_is_read`).
const STRICTER_IMAGE_RULE: &str = "rdex refuses the image by a structural rule SRM does not check";

/// An uncompressed (`#-`) table stream whose edit-and-continue indirection
/// tables (`FieldPtr`, `MethodPtr`, `ParamPtr`, `EventPtr`, `PropertyPtr`)
/// have rows: rdex refuses it by name, `PE0102` (a limitation of the
/// reader, wave 6 task 12's `IndirectionTable`), and SRM follows them.
const INDIRECTION_TABLES: &str = "an uncompressed stream's indirection tables have rows (rdex: PE0102, not followed; SRM follows them)";

/// SRM's tables: every type-system table but the four deprecated ones, and
/// the portable PDB tables `0x30..=0x37` (`TableMask.AllTables`).
fn srm_knows_table(table: u32) -> bool {
    table <= 0x2C && !matches!(table, 0x21 | 0x22 | 0x24 | 0x25) || (0x30..=0x37).contains(&table)
}

/// Whether rdex's reading of `bytes` records `table` as not sorted by its
/// key: T2's departure for an interop table, or — for `GenericParam`, which
/// rdex reads into the image — owners that do not ascend in row order.
fn rdex_finds_unsorted(bytes: &[u8], table: u8) -> bool {
    if table == table::GENERIC_PARAM {
        let Ok(Some(image)) = read_managed_image(bytes) else {
            return false;
        };
        // TypeOrMethodDef, as the column holds it: row << 1 | tag.
        let mut owners: Vec<(u32, u32)> = Vec::new();
        for ty in &image.types {
            for g in &ty.generic_params {
                owners.push((g.token.rid(), ty.token.rid() << 1));
            }
            for m in &ty.methods {
                for g in &m.generic_params {
                    owners.push((g.token.rid(), (m.token.rid() << 1) | 1));
                }
            }
        }
        owners.sort_unstable();
        return owners.windows(2).any(|w| w[1].1 < w[0].1);
    }
    interop::read_interop(bytes, &ClrReadLimits::new())
        .ok()
        .flatten()
        .is_some_and(|tables| {
            tables
                .departures
                .iter()
                .any(|d| matches!(d, InteropDeparture::NotSorted { table: t } if *t == table))
        })
}

/// The table a lookup line's kind reads.
fn table_of_lookup(kind: &str) -> Option<u8> {
    match kind {
        "import" => Some(table::IMPL_MAP),
        "layout" => Some(table::CLASS_LAYOUT),
        "offset" => Some(table::FIELD_LAYOUT),
        "fdefault" | "pdefault" => Some(table::CONSTANT),
        "gparam" => Some(table::GENERIC_PARAM),
        _ => None,
    }
}

/// The table SRM's "Metadata table X not sorted." names.
fn table_named(name: &str) -> Option<u8> {
    (0..table::COUNT).find(|&t| {
        let known = match t {
            table::IMPL_MAP => "ImplMap",
            table::CLASS_LAYOUT => "ClassLayout",
            table::FIELD_LAYOUT => "FieldLayout",
            table::CONSTANT => "Constant",
            table::GENERIC_PARAM => "GenericParam",
            _ => return false,
        };
        known == name
    })
}

/// rdex's first refusal of `bytes` in the reads a leg makes: the image,
/// then the `TypeSpec` rows, then the interop tables.
/// Which of rdex's reads refused a file.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Read {
    Image,
    TypeSpecs,
    Interop,
}

/// rdex's first refusal of `bytes` in the reads a leg makes: the image,
/// then the `TypeSpec` rows, then the interop tables.
fn rdex_refusal(bytes: &[u8]) -> Option<(Read, rdex::clr_metadata::ClrMetadataError)> {
    read_managed_image(bytes)
        .err()
        .map(|e| (Read::Image, e))
        .or_else(|| {
            rdex::clr_metadata::read_type_specs(bytes)
                .err()
                .map(|e| (Read::TypeSpecs, e))
        })
        .or_else(|| {
            interop::read_interop(bytes, &ClrReadLimits::new())
                .err()
                .map(|e| (Read::Interop, e))
        })
}

/// Whether rdex's keyed lookup for `key` answers what a linear scan of the
/// rows it read answers: the one row naming the key (or its withholding
/// departure), none (`Absent`), or a key two rows name (`DuplicateKey`) —
/// so a table not sorted by its key excuses SRM's binary search, never an
/// error in rdex's own index.
fn lookup_matches_scan(tables: &InteropTables, kind: &str, key: Token) -> bool {
    let (rows, entry): (Vec<Token>, Option<Token>) = match kind {
        "import" => (
            tables
                .impl_maps
                .iter()
                .filter(|r| r.member == key)
                .map(|r| r.token)
                .collect(),
            match tables.import_of(key) {
                InteropEntry::Row(r) => Some(r.token),
                _ => None,
            },
        ),
        "layout" => (
            tables
                .class_layouts
                .iter()
                .filter(|r| r.parent == key)
                .map(|r| r.token)
                .collect(),
            match tables.layout_of(key) {
                InteropEntry::Row(r) => Some(r.token),
                _ => None,
            },
        ),
        "offset" => (
            tables
                .field_layouts
                .iter()
                .filter(|r| r.field == key)
                .map(|r| r.token)
                .collect(),
            match tables.offset_of(key) {
                InteropEntry::Row(r) => Some(r.token),
                _ => None,
            },
        ),
        "fdefault" | "pdefault" => (
            tables
                .constants
                .iter()
                .filter(|r| r.parent == key)
                .map(|r| r.token)
                .collect(),
            match tables.constant_of(key) {
                InteropEntry::Row(r) => Some(r.token),
                _ => None,
            },
        ),
        _ => return false,
    };
    // The departure of the table this kind reads, and no other: a field can
    // be a duplicate `ImplMap` key and have one `Constant` row, and the one
    // does not excuse the other (task FUZZ).
    let withheld = table_of_lookup(kind).and_then(|t| tables.withheld(t, key));
    match (rows.as_slice(), entry, withheld) {
        ([], None, None) => true,
        ([row], Some(answered), None) => *row == answered,
        ([_], None, Some(d)) => d.withholds(),
        ([_, _, ..], None, Some(d)) => {
            matches!(d, InteropDeparture::DuplicateKey { .. }) || d.withholds()
        }
        _ => false,
    }
}

/// A disagreement named: which pinned difference it is, or `None` for one
/// no rule names — a finding. `tables` is how each file came out in the
/// tables leg, which reads every row, and `signatures_refused` the files
/// both refused in the signature leg, which reads every `TypeSpec`.
fn named_difference(
    wrapped: &Path,
    line: &str,
    tables: &BTreeMap<String, Outcome>,
    signatures_refused: &std::collections::BTreeSet<String>,
) -> Option<&'static str> {
    let bytes = std::fs::read(wrapped).ok()?;
    let key = wrapped.to_string_lossy().into_owned();
    // A whole file one reader refused and the other read.
    if let Some((_, answers)) = line.split_once(": SRM answered ") {
        use rdex::clr_metadata::ClrMetadataError as E;
        if answers.contains(" and rdex a refusal (") {
            return match rdex_refusal(&bytes)? {
                (
                    _,
                    E::NestingTooDeep { .. }
                    | E::GenericParamOwnerOutOfRange { .. }
                    | E::MembersOwnedByNobody { .. },
                ) => Some(STRICTER_IMAGE_RULE),
                (_, E::IndirectionTable { .. }) => Some(INDIRECTION_TABLES),
                // The SRM mode that reads every row of what rdex refused
                // refuses the file too.
                (Read::Image, _) => matches!(tables.get(&key), Some(Outcome::BothRefused { .. }))
                    .then_some(EAGER_IMAGE_READ),
                (Read::TypeSpecs, _) => signatures_refused
                    .contains(&key)
                    .then_some(EAGER_IMAGE_READ),
                (Read::Interop, _) => None,
            };
        }
        let srm = answers.strip_prefix("a refusal (")?;
        if let Some(mask) = srm
            .split_once("Unknown tables: 0x")
            .and_then(|(_, rest)| rest.get(..16))
            .and_then(|hex| u64::from_str_radix(hex, 16).ok())
        {
            let unknown: Vec<u32> = (0..64)
                .filter(|&t| mask & (1 << t) != 0 && !srm_knows_table(t))
                .collect();
            let deprecated = !unknown.is_empty()
                && unknown
                    .iter()
                    .all(|t| matches!(t, 0x21 | 0x22 | 0x24 | 0x25));
            return deprecated.then_some(DEPRECATED_TABLES);
        }
        let name = srm
            .split_once("Metadata table ")?
            .1
            .split_once(" not sorted")?
            .0;
        let table = table_named(name)?;
        return rdex_finds_unsorted(&bytes, table).then_some(if table == table::GENERIC_PARAM {
            GENERIC_PARAM_NOT_SORTED
        } else {
            NOT_SORTED
        });
    }
    // One line: `<path>: SRM only (Nx): <line>` or `<path>: rdex only (Nx): <line>`.
    let (side, rest) = if let Some(at) = line.find(": rdex only (") {
        ("rdex", &line[at + ": rdex only (".len()..])
    } else {
        let at = line.find(": SRM only (")?;
        ("srm", &line[at + ": SRM only (".len()..])
    };
    let text = rest.split_once("): ")?.1;
    let mut fields = text.split('\t');
    let kind = fields.next()?;
    let token = Token(u32::from_str_radix(fields.next()?, 16).ok()?);
    let last = text.rsplit('\t').next()?;
    if let Some(table) = table_of_lookup(kind) {
        if table != table::GENERIC_PARAM
            && let Some(tables) = interop::read_interop(&bytes, &ClrReadLimits::new())
                .ok()
                .flatten()
            // The table this line's kind reads, and no other (task FUZZ).
            && matches!(
                tables.withheld(table, token),
                Some(InteropDeparture::DuplicateKey { .. })
            )
        {
            return Some(DUPLICATE_KEY);
        }
        if !rdex_finds_unsorted(&bytes, table) {
            return None;
        }
        if table == table::GENERIC_PARAM {
            return Some(GENERIC_PARAM_NOT_SORTED);
        }
        // SRM's answer is excused by the order; rdex's is not: its index
        // must answer what a scan of the rows it read answers for the key.
        let tables = interop::read_interop(&bytes, &ClrReadLimits::new()).ok()??;
        return lookup_matches_scan(&tables, kind, token).then_some(NOT_SORTED);
    }
    // rdex refuses by a rule stricter than SRM on purpose (T1, T2): the
    // refusal re-read from rdex's own decoder, and the rule named.
    let refused_by_rdex = (side == "rdex") == (last == "refused");
    if !refused_by_rdex {
        return None;
    }
    let image = read_managed_image(&bytes).ok()??;
    match kind {
        "field" | "method" | "memberref" | "typespec" => {
            let error = match kind {
                "field" => image
                    .types
                    .iter()
                    .flat_map(|ty| &ty.fields)
                    .find(|f| f.token == token)
                    .and_then(|f| sig::decode_field_signature(&f.signature).err()),
                "method" => image
                    .method(token)
                    .and_then(|(_, m)| sig::decode_method_signature(&m.signature).err()),
                "memberref" => image
                    .member_refs
                    .iter()
                    .find(|r| r.token == token)
                    .and_then(|r| sig::decode_member_ref_signature(&r.signature).err()),
                _ => rdex::clr_metadata::read_type_specs(&bytes)
                    .ok()
                    .flatten()?
                    .iter()
                    .find(|s| s.token == token)
                    .and_then(|s| sig::decode_type_spec_signature(&s.signature).err()),
            }?;
            stricter_rule(&error)
        }
        "cattr" => {
            let specs = rdex::clr_metadata::read_type_specs(&bytes).ok()??;
            let a = image.custom_attributes.iter().find(|a| a.token == token)?;
            let enums = Enums::new();
            let mut types = PopulationTypes {
                image: &image,
                enums: &enums,
            };
            let error = AttributeContext::new(&image, &specs)
                .decode(a, &mut types)
                .err()?;
            stricter_value_rule(&error)
        }
        _ => None,
    }
}

/// **The batch oracle of the `clr_metadata` fuzz target** (task FUZZ): every
/// committed seed and regression — and every file of the saved corpus
/// directories `RDEX_FUZZ_CORPUS` names, when it is set — wrapped in the PE
/// the target reads it through (`fuzz_oracles::clr::wrap`) and put in front
/// of SRM in the three modes the other legs use: the tables row for row,
/// every signature, and every interop row and value (each file's enums its
/// own: no resolution list). SRM is not run per fuzz input, which would be
/// thousands of times too slow; the fuzzer saves its corpus and this
/// compares all of it in one run of each mode.
///
/// **Zero unnamed disagreements.** A disagreement is allowed only as one of
/// the differences already pinned elsewhere in this file, each recognised by
/// re-reading rdex's own answer: a key two interop rows name (withheld by
/// rdex, one row answered by SRM), and a signature or value rdex refuses by
/// one of its stricter-than-SRM rules (`stricter_rule`,
/// `stricter_value_rule`). Any other is a finding, printed with the input it
/// came from.
///
/// Over a fuzz run's saved corpus:
/// `RDEX_FUZZ_CORPUS=<corpus dir> cargo test -p rdex --test clr_metadata_host_oracle every_clr_metadata_fuzz_input -- --nocapture`.
#[test]
fn every_clr_metadata_fuzz_input_reads_as_the_hosts_reader_does() {
    let Some(helper) = helper_or_skip() else {
        return;
    };
    let sources = fuzz_inputs();
    assert!(
        !sources.is_empty(),
        "no fuzz input found: the committed seeds are missing"
    );
    let dir =
        Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("fuzz-batch-{}", std::process::id()));
    std::fs::create_dir_all(&dir)
        .unwrap_or_else(|error| panic!("creating {}: {error}", dir.display()));
    let inputs: Vec<FuzzInput> = sources
        .iter()
        .enumerate()
        .map(|(index, source)| {
            let root = std::fs::read(source)
                .unwrap_or_else(|error| panic!("reading {}: {error}", source.display()));
            let wrapped = dir.join(format!("{index:06}.dll"));
            std::fs::write(&wrapped, fuzz_oracles::clr::wrap(&root))
                .unwrap_or_else(|error| panic!("writing {}: {error}", wrapped.display()));
            FuzzInput {
                source: source.clone(),
                wrapped,
            }
        })
        .collect();
    let paths: Vec<PathBuf> = inputs.iter().map(|i| i.wrapped.clone()).collect();
    let source_of = |path: &str| {
        inputs
            .iter()
            .find(|i| i.wrapped.to_string_lossy() == path)
            .map_or(path.to_string(), |i| i.source.display().to_string())
    };
    // Every disagreement is classified, not the first 60 a person reads.
    DISAGREEMENTS_KEPT.with(|kept| kept.set(usize::MAX));
    let mut tables = compare(&helper, &paths, &[]);
    let mut signatures = compare_signatures(&helper, &paths);
    let mut interop = compare_interop(&helper, &[], &paths, false);
    DISAGREEMENTS_KEPT.with(|kept| kept.set(60));
    let mut named: BTreeMap<&'static str, u64> = BTreeMap::new();
    let mut unnamed: Vec<String> = Vec::new();
    // Per leg and line kind, the unnamed ones: the classes a reader looks at.
    let mut classes: BTreeMap<String, (u64, String)> = BTreeMap::new();
    for (leg, lines) in [
        ("tables", &tables.disagreements),
        ("signatures", &signatures.disagreements),
        ("interop", &interop.disagreements),
    ] {
        for line in lines {
            let path = line.split(": ").next().unwrap_or("");
            match named_difference(
                Path::new(path),
                line,
                &tables.outcomes,
                &signatures.refused_by_both,
            ) {
                Some(rule) => *named.entry(rule).or_default() += 1,
                None => {
                    let kind = line
                        .split_once("only (")
                        .and_then(|(_, rest)| rest.split_once("): "))
                        .map_or("whole file", |(_, text)| kind_of(text));
                    let entry = classes
                        .entry(format!("{leg} {kind}"))
                        .or_insert_with(|| (0, format!("{} <- {line}", source_of(path))));
                    entry.0 += 1;
                    unnamed.push(format!("{leg}: {} <- {line}", source_of(path)));
                }
            }
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
    let listing = Path::new(env!("CARGO_TARGET_TMPDIR")).join("fuzz-batch-unnamed.txt");
    let _ = std::fs::write(&listing, unnamed.join("\n"));
    for tally in [
        &mut tables.disagreements,
        &mut signatures.disagreements,
        &mut interop.disagreements,
    ] {
        tally.truncate(60);
    }
    eprintln!("{}", report("fuzz inputs: the tables", &tables));
    eprintln!(
        "{}",
        signature_report("fuzz inputs: signatures", &signatures)
    );
    eprintln!(
        "{}",
        interop_report("fuzz inputs: interop rows and values", &interop)
    );
    eprintln!(
        "fuzz inputs: {} ({} managed to both in the tables leg); named differences: {named:?}; unnamed: {} (all of them in {})",
        inputs.len(),
        tables.managed,
        unnamed.len(),
        listing.display()
    );
    let mut summary = String::new();
    for (class, (count, first)) in &classes {
        let _ = writeln!(summary, "  {class}: {count}, the first: {first}");
    }
    assert!(
        unnamed.is_empty(),
        "{} disagreement(s) between rdex and System.Reflection.Metadata that no pinned difference names, each a finding; by leg and line kind:\n{summary}",
        unnamed.len()
    );
    // Every named difference is met by the committed inputs alone, so a rule
    // nothing exercises any more — a witness deleted, a reader changed so the
    // rule no longer fires — is noticed rather than kept as a blank excuse.
    if std::env::var_os(FUZZ_CORPUS_ENV).is_none() {
        let unmet: Vec<&str> = NAMED_DIFFERENCES
            .iter()
            .copied()
            .filter(|rule| !named.contains_key(rule))
            .collect();
        assert!(
            unmet.is_empty(),
            "named differences no committed input meets: {unmet:?}"
        );
    }
}
