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
//! `RDEX_REQUIRE_CLR_ORACLE=1` turns every skip — no `csc.exe`, no `dotnet`
//! — into a failure by name; `cargo xtask gate` sets it.

mod clr_fixture;

/// This file's strict-mode variable — one gate for the task's two files, as
/// `RDEX_REQUIRE_APISET_ORACLE` is for its two.
const REQUIRE_CLR_ORACLE: &str = "RDEX_REQUIRE_CLR_ORACLE";

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io::BufRead;
use std::path::{Path, PathBuf};

use clr_fixture::Variant;
use rdex::clr_metadata::{ManagedImage, Token, read_managed_image};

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
    let stream = image.streams.iter().find(|s| s.name == "#Strings")?;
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
            lines.push(format!(
                "method\t{}\t{}\t{:08X}\t{:04X}\t{:04X}\t{}\t{}",
                tok(Some(m.token)),
                tok(Some(ty.token)),
                m.rva.unwrap_or(0),
                m.impl_flags,
                m.flags,
                esc(&m.name),
                hex(&m.signature)
            ));
            match &m.il_body {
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
        if self.disagreements.len() < 60 {
            self.disagreements.push(what);
        }
    }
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
