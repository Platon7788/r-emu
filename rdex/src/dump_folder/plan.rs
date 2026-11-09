//! What both schemas' builders share (task ARCH-AUDIT-2a2): the loader's
//! state (the folder's paths, the findings, the bytes read), the plan they
//! produce, and the pieces of a file split by permission and holes.

use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use remu64::Permission;

use super::findings::Findings;
use super::legacy;
use super::paths::{Paths, Resolved};
use super::pe::Headers;
use crate::cancel::{Cancelled, Checkpoint};
use crate::diagnostics::{
    DUMP_FOLDER_ENTRIES_OVERLAP, DUMP_FOLDER_ENTRY_UNSETTLED, DUMP_FOLDER_FILE_LENGTH,
    DUMP_FOLDER_FILE_UNUSABLE,
};
use crate::pe_image::characteristics_to_permission;
use crate::piece_memory::{AddressWidth, Piece};
use crate::process_snapshot::{
    FolderPassport, KeyFile, ModulePart, ProcessWorlds, SnapshotRegion, ThreadPart,
};
use crate::thread_context::ProcessArchitecture;

/// The parts of the snapshot, before any piece is opened.
#[derive(Debug)]
pub(crate) struct Plan {
    pub(crate) architecture: ProcessArchitecture,
    pub(crate) width: AddressWidth,
    pub(crate) worlds: ProcessWorlds,
    pub(crate) pieces: Vec<Piece>,
    pub(crate) modules: Vec<ModulePart>,
    pub(crate) threads: Vec<ThreadPart>,
    pub(crate) regions: Option<Vec<SnapshotRegion>>,
    pub(crate) declared_peb: (Option<u64>, Option<u64>),
    /// The `V2` key's members: every file that holds a byte of the pieces.
    pub(crate) key_v2: Vec<KeyFile>,
    /// Final placement for the offset-aware Memory64 key (V3).
    pub(crate) key_layout: Vec<Piece>,
}

/// What a builder hands back.
pub(crate) struct Built {
    pub(crate) plan: Plan,
    pub(crate) passport: FolderPassport,
    pub(crate) legacy: legacy::Input,
    /// Bytes read outside the loader's counted reads (the regions manifest).
    pub(crate) extra_bytes_read: u64,
}

/// The loader's state.
pub(crate) struct Loader<'a, 'p> {
    pub(crate) folder: PathBuf,
    pub(crate) paths: Paths,
    pub(crate) findings: Findings,
    pub(crate) bitness: u32,
    pub(crate) bytes_read: u64,
    /// An ordinary source resolved to a nonempty file, even if later rules
    /// exclude all its bytes. Such a refusal must not claim an empty folder.
    pub(crate) had_bytes: bool,
    pub(crate) checkpoint: &'a Checkpoint<'p>,
}

/// Which length governs a file whose manifest declares one (`PE0283`, task
/// R42): [`Loader::governed_by_header`]'s rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Governs {
    /// No declared size, or it is the file's length.
    Agreed,
    /// The header's extent is the file's length: the file, whole.
    File,
    /// The header's extent is the declared size: the declared size, at most
    /// the file's length.
    Declared,
    /// No witness: the shorter of the two.
    Shorter,
}

/// How much of a module file's start is read for its headers: the header
/// page, more only when its section table runs past it, never past 64 KiB.
const HEAD_PAGE: usize = 0x1000;
const HEAD_MAX: usize = 64 << 10;

impl<'a, 'p> Loader<'a, 'p> {
    pub(crate) fn new(folder: &Path, bitness: u32, checkpoint: &'a Checkpoint<'p>) -> Self {
        Loader {
            folder: folder.to_path_buf(),
            paths: Paths::new(folder),
            findings: Findings::default(),
            bitness,
            bytes_read: 0,
            had_bytes: false,
            checkpoint,
        }
    }

    /// `name` resolved under the folder, or `None` with a `PE0282`.
    pub(crate) fn file(&mut self, name: &str, what: &str) -> Option<Resolved> {
        match self.paths.file(name) {
            Ok(resolved) if resolved.len == 0 => {
                self.findings.degraded(
                    DUMP_FOLDER_FILE_UNUSABLE,
                    format!("{what}'s file is empty, so it holds no byte"),
                    name,
                );
                None
            }
            Ok(resolved) => {
                self.had_bytes = true;
                Some(resolved)
            }
            Err(why) => {
                self.findings.degraded(
                    DUMP_FOLDER_FILE_UNUSABLE,
                    format!("{what}'s file is not used"),
                    why,
                );
                None
            }
        }
    }

    /// `len` bytes of `path` at `offset` (fewer at the file's end), counted.
    pub(crate) fn read_range(&mut self, path: &Path, offset: u64, len: usize) -> Option<Vec<u8>> {
        let mut file = std::fs::File::open(path).ok()?;
        file.seek(SeekFrom::Start(offset)).ok()?;
        let mut out = Vec::new();
        file.take(len as u64).read_to_end(&mut out).ok()?;
        self.bytes_read += out.len() as u64;
        Some(out)
    }

    /// A module file's headers: its first page, and up to 64 KiB when the
    /// section table needs more. The bytes, and the parsed headers when they
    /// are a PE's.
    pub(crate) fn head(&mut self, path: &Path) -> Option<(Vec<u8>, Option<Headers>)> {
        self.head_at(path, 0, u64::MAX)
    }

    /// The same bounded header read inside one captured container piece.
    pub(crate) fn head_at(
        &mut self,
        path: &Path,
        offset: u64,
        available: u64,
    ) -> Option<(Vec<u8>, Option<Headers>)> {
        let mut bytes = self.read_range(path, offset, available.min(HEAD_PAGE as u64) as usize)?;
        if let Some(needed) = Headers::needed(&bytes)
            && needed > bytes.len()
            && bytes.len() == HEAD_PAGE
        {
            let more = needed
                .min(HEAD_MAX)
                .min(available.min(HEAD_MAX as u64) as usize)
                - HEAD_PAGE;
            if let Some(rest) = self.read_range(path, offset + HEAD_PAGE as u64, more) {
                bytes.extend_from_slice(&rest);
            }
        }
        let headers = Headers::parse(&bytes);
        Some((bytes, headers))
    }

    /// A file's declared length against its real one, with no header to
    /// consult (a region, a capture segment): the shorter governs (`PE0283`).
    pub(crate) fn governed(
        &mut self,
        what: &str,
        name: &str,
        declared: Option<u64>,
        real: u64,
    ) -> u64 {
        self.decide(what, name, declared, real, None, false).0
    }

    /// A module file's declared length against its real one, with its PE
    /// header's mapped extent ([`Headers::mapped_extent`]) as the witness
    /// (task R42; the owner's rule: the module's own header beats the
    /// passport, as in `PE0284`). Every answer is at most `real`.
    ///
    /// * The extent is the file's length: the file governs, served whole,
    ///   and `PE0283` is a note naming the manifest's defect. Except when the
    ///   file is longer than declared and every byte past the declared size
    ///   is zero (review I1): that tail is taken as not captured (a pre-sized
    ///   or zero-extended file), and the shorter governs, `Degraded`, so the
    ///   2a2 promise "Absent, never zeros" holds.
    /// * The extent is the declared size: the declared size governs, a note
    ///   naming the file's length when the file is longer, `Degraded` when it
    ///   is shorter (the bytes past its end are `Absent`).
    /// * Neither, or no extent (not a PE, a header that contradicts itself,
    ///   a region): the shorter governs, `PE0283` `Degraded` as before.
    pub(crate) fn governed_by_header(
        &mut self,
        what: &str,
        name: &str,
        path: &Path,
        declared: Option<u64>,
        real: u64,
        extent: Option<u64>,
    ) -> Result<(u64, Governs), Cancelled> {
        let zero_tail = match (declared, extent) {
            (Some(declared), Some(extent)) if extent == real && real > declared => {
                self.all_zero(path, declared, real)?
            }
            _ => false,
        };
        Ok(self.decide(what, name, declared, real, extent, zero_tail))
    }

    /// Whether every byte of `path` in `[from, to)` is zero, read through a
    /// fixed 64 KiB buffer (never one sized by a declared number), counted,
    /// the probe asked per chunk, stopping at the first byte that is not
    /// zero. A file that cannot be read answers `false`: its pieces are
    /// refused later by the reader that maps them.
    fn all_zero(&mut self, path: &Path, from: u64, to: u64) -> Result<bool, Cancelled> {
        let Ok(mut file) = std::fs::File::open(path) else {
            return Ok(false);
        };
        if file.seek(SeekFrom::Start(from)).is_err() {
            return Ok(false);
        }
        let mut buf = [0u8; 64 << 10];
        let mut left = to - from;
        while left > 0 {
            self.checkpoint.check()?;
            let want = buf.len().min(usize::try_from(left).unwrap_or(usize::MAX));
            let n = match file.read(&mut buf[..want]) {
                Ok(0) | Err(_) => return Ok(false),
                Ok(n) => n,
            };
            self.bytes_read += n as u64;
            if buf[..n].iter().any(|&b| b != 0) {
                return Ok(false);
            }
            left -= n as u64;
        }
        Ok(true)
    }

    /// The rule of [`Loader::governed_by_header`], given whether the tail
    /// past the declared size is all zero.
    fn decide(
        &mut self,
        what: &str,
        name: &str,
        declared: Option<u64>,
        real: u64,
        extent: Option<u64>,
        zero_tail: bool,
    ) -> (u64, Governs) {
        let Some(declared) = declared.filter(|&declared| declared != real) else {
            return (real, Governs::Agreed);
        };
        let example =
            |extent: u64| format!("{name}: file {real}, declared {declared}, header {extent}");
        match extent {
            Some(extent) if extent == real && zero_tail => {
                self.findings.degraded(
                    DUMP_FOLDER_FILE_LENGTH,
                    format!(
                        "{what}'s file length differs from its declared size, and its PE header's mapped extent is the file length, but every byte past the declared size is zero: that tail is taken as not captured, so the shorter governs, and the rest is Absent"
                    ),
                    example(extent),
                );
                (declared, Governs::Shorter)
            }
            Some(extent) if extent == real => {
                self.findings.note(
                    DUMP_FOLDER_FILE_LENGTH,
                    format!(
                        "{what}'s file length differs from its declared size, and its PE header's mapped extent is the file length: the header wins, the whole file is served, and the declared size is the producer's defect"
                    ),
                    example(extent),
                );
                (real, Governs::File)
            }
            Some(extent) if extent == declared => {
                let reason = format!(
                    "{what}'s file length differs from its declared size, and its PE header's mapped extent is the declared size: the declared size governs, and"
                );
                if real > declared {
                    self.findings.note(
                        DUMP_FOLDER_FILE_LENGTH,
                        format!("{reason} the file's bytes past it are not served"),
                        example(extent),
                    );
                } else {
                    self.findings.degraded(
                        DUMP_FOLDER_FILE_LENGTH,
                        format!("{reason} the bytes past the file's end are Absent"),
                        example(extent),
                    );
                }
                (declared.min(real), Governs::Declared)
            }
            _ => {
                self.findings.degraded(
                    DUMP_FOLDER_FILE_LENGTH,
                    format!(
                        "{what}'s file length differs from its declared size: the shorter governs, and the rest is Absent"
                    ),
                    format!("{name}: file {real}, declared {declared}"),
                );
                (declared.min(real), Governs::Shorter)
            }
        }
    }

    pub(crate) fn unsettled(&mut self, reason: impl Into<String>, example: impl Into<String>) {
        self.findings
            .degraded(DUMP_FOLDER_ENTRY_UNSETTLED, reason, example);
    }

    pub(crate) fn unsettled_note(&mut self, reason: impl Into<String>, example: impl Into<String>) {
        self.findings
            .note(DUMP_FOLDER_ENTRY_UNSETTLED, reason, example);
    }

    pub(crate) fn overlap(&mut self, reason: impl Into<String>, example: impl Into<String>) {
        self.findings
            .degraded(DUMP_FOLDER_ENTRIES_OVERLAP, reason, example);
    }
}

/// `[s, e)` minus the sorted, disjoint `cut` ranges.
pub(crate) fn minus(s: u64, e: u64, cut: &[(u64, u64)]) -> Vec<(u64, u64)> {
    let mut out = Vec::new();
    let mut at = s;
    let first = cut.partition_point(|c| c.1 <= s);
    for &(cs, ce) in &cut[first..] {
        if cs >= e {
            break;
        }
        if cs > at {
            out.push((at, cs));
        }
        at = at.max(ce);
    }
    if at < e {
        out.push((at, e));
    }
    out
}

/// Sorted ranges merged.
pub(crate) fn merged(mut ranges: Vec<(u64, u64)>) -> Vec<(u64, u64)> {
    ranges.retain(|(s, e)| s < e);
    ranges.sort_unstable();
    let mut out: Vec<(u64, u64)> = Vec::new();
    for (s, e) in ranges {
        match out.last_mut() {
            Some(last) if s <= last.1 => last.1 = last.1.max(e),
            _ => out.push((s, e)),
        }
    }
    out
}

/// Pieces of `path` mapped at `base`: each of `spans` (`(rva, end, rights)`,
/// sorted, disjoint, inside `[0, len)`) minus the absolute `holes`. Returns
/// the bytes mapped.
pub(crate) fn emit(
    pieces: &mut Vec<Piece>,
    base: u64,
    path: &Path,
    spans: &[(u64, u64, Permission)],
    holes: &[(u64, u64)],
) -> u64 {
    let mut mapped = 0;
    for &(s, e, rights) in spans {
        // The callers refuse an entry whose end has no u64 before they get
        // here; a span past the address space maps nothing rather than wrap
        // (review C1).
        let (Some(start), Some(end)) = (base.checked_add(s), base.checked_add(e)) else {
            continue;
        };
        for (from, to) in minus(start, end, holes) {
            pieces.push(Piece::new(from, to - from, path, from - base, rights));
            mapped += to - from;
        }
    }
    mapped
}

/// A module's spans by its section table: the headers and every gap read
/// as `R`, each section by its characteristics; every span readable (the
/// capture proves read access, RGN0023's floor).
pub(crate) fn section_spans(headers: Option<&Headers>, len: u64) -> Vec<(u64, u64, Permission)> {
    let mut spans: Vec<(u64, u64, Permission)> = Vec::new();
    let mut at = 0u64;
    if let Some(headers) = headers {
        let mut sections: Vec<(u64, u64, u32)> = headers
            .sections
            .iter()
            .map(|s| {
                let end = s.aligned_end(headers.section_alignment);
                (u64::from(s.va), end, s.characteristics)
            })
            .collect();
        sections.sort_unstable();
        for (s, e, ch) in sections {
            let (s, e) = (s.max(at), e.min(len));
            if s >= e {
                continue;
            }
            if at < s {
                spans.push((at, s, Permission::READ));
            }
            spans.push((s, e, characteristics_to_permission(ch) | Permission::READ));
            at = e;
        }
    }
    if at < len {
        spans.push((at, len, Permission::READ));
    }
    spans
}

/// A `PAGE_*` protection's rights (`PAGE_GUARD`, `PAGE_NOCACHE` and
/// `PAGE_WRITECOMBINE` set aside); `None` for an unknown value.
pub(crate) fn protect_rights(protect: u64) -> Option<Permission> {
    let r = Permission::READ;
    let w = Permission::WRITE;
    let x = Permission::EXEC;
    Some(match protect & 0xff {
        0x01 => Permission::NONE,
        0x02 => r,
        0x04 | 0x08 => r | w,
        0x10 => x,
        0x20 => r | x,
        0x40 | 0x80 => r | w | x,
        _ => return None,
    })
}

/// A dumper's protection spelling (`R`, `RW`, `RX`, `RWX`, `WC`, `WCX`, `X`,
/// `NA`); `None` when unknown.
pub(crate) fn protection_rights(text: &str) -> Option<Permission> {
    let t = text.trim().to_ascii_uppercase();
    let mut p = Permission::NONE;
    match t.as_str() {
        "NA" | "NOACCESS" | "-" => return Some(p),
        "" => return None,
        _ => {}
    }
    let mut rest = t.as_str();
    if let Some(r) = rest.strip_prefix("WC") {
        p |= Permission::READ | Permission::WRITE;
        rest = r;
    }
    for c in rest.chars() {
        p |= match c {
            'R' => Permission::READ,
            'W' => Permission::WRITE | Permission::READ,
            'X' => Permission::EXEC,
            _ => return None,
        };
    }
    Some(p)
}

/// A GUID as the manifest spells it (`5cea1886-2169-2d0a-b698-70a5c31168cf`)
/// in `RSDS` byte order: `Data1..3` little-endian, `Data4` as written.
pub(crate) fn guid_bytes(text: &str) -> Option<[u8; 16]> {
    let t = text.trim().trim_start_matches('{').trim_end_matches('}');
    let parts: Vec<&str> = t.split('-').collect();
    if parts.len() != 5
        || [8, 4, 4, 4, 12]
            .iter()
            .zip(&parts)
            .any(|(n, p)| p.len() != *n || !p.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return None;
    }
    let d1 = u32::from_str_radix(parts[0], 16).ok()?;
    let d2 = u16::from_str_radix(parts[1], 16).ok()?;
    let d3 = u16::from_str_radix(parts[2], 16).ok()?;
    let rest = format!("{}{}", parts[3], parts[4]);
    let mut out = [0u8; 16];
    out[..4].copy_from_slice(&d1.to_le_bytes());
    out[4..6].copy_from_slice(&d2.to_le_bytes());
    out[6..8].copy_from_slice(&d3.to_le_bytes());
    for i in 0..8 {
        out[8 + i] = u8::from_str_radix(&rest[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}

/// One region file or capture segment a builder would map: what [`place`]
/// orders, checks for a tie no rule decides, and emits.
pub(crate) struct Source {
    /// Where its first byte goes.
    pub(crate) base: u64,
    /// The file's name as the manifest lists it: the order's tiebreak (A5).
    pub(crate) name: String,
    pub(crate) path: PathBuf,
    /// How many of its bytes map (the file's governed length, clipped).
    pub(crate) len: u64,
    pub(crate) rights: Permission,
    /// Absolute holes, sorted and disjoint.
    pub(crate) holes: Vec<(u64, u64)>,
    /// The entry's declared size and digest, for the key's member.
    pub(crate) size: u64,
    pub(crate) declared: Option<String>,
}

/// Emits the region pieces of `sources` after the modules' (fix round 2,
/// review N3), and answers the key members: each source that mapped a byte,
/// as `(base, size, path, declared sha256)`.
///
/// * **One order for every source.** Region files and capture segments,
///   from every row together, are taken by `(base, file name)` and then by
///   everything else they declare, so the order is total: which of two
///   sources over one byte is earlier, and keeps it in [`disjoint`]
///   (`PE0285`), never depends on the manifest's order, across rows or
///   inside one.
/// * **A tie no rule decides is refused.** Sources at one base from one file
///   map the same bytes, so the bytes cannot decide which protection they
///   have. When their rights differ, none of them is mapped (`PE0285`,
///   naming the base, the file and the rights): picking one would let the
///   listing decide (the owner's ruling: apply an overlap rule where one
///   exists, otherwise refuse).
pub(crate) fn place(
    loader: &mut Loader<'_, '_>,
    pieces: &mut Vec<Piece>,
    mut sources: Vec<Source>,
) -> Vec<(u64, u64, PathBuf, Option<String>)> {
    sources.sort_by(|a, b| {
        (
            a.base,
            &a.name,
            a.len,
            a.rights.bits(),
            &a.holes,
            a.size,
            &a.declared,
            &a.path,
        )
            .cmp(&(
                b.base,
                &b.name,
                b.len,
                b.rights.bits(),
                &b.holes,
                b.size,
                &b.declared,
                &b.path,
            ))
    });
    let mut members = Vec::new();
    let mut rest = sources.as_slice();
    while let Some(first) = rest.first() {
        let n = rest
            .iter()
            .take_while(|s| s.base == first.base && s.name == first.name)
            .count();
        let (group, after) = rest.split_at(n);
        rest = after;
        if group.iter().any(|s| s.rights.bits() != first.rights.bits()) {
            let mut rights: Vec<String> = group.iter().map(|s| format!("{:?}", s.rights)).collect();
            rights.sort();
            rights.dedup();
            loader.overlap(
                "entries map one file at one base with different protections: none of them is mapped, since no rule picks one",
                format!("{:#x} {}: {}", first.base, first.name, rights.join(" vs ")),
            );
            continue;
        }
        for s in group {
            let mapped = emit(pieces, s.base, &s.path, &[(0, s.len, s.rights)], &s.holes);
            if mapped > 0 {
                members.push((s.base, s.size, s.path.clone(), s.declared.clone()));
            }
        }
    }
    members
}

/// Pieces sorted, and any that overlap an earlier one cut (`PE0285`): the
/// builders keep modules first, so a module's bytes win. Within each kind
/// the builders order their entries by `(base, file name)` (A5; regions
/// through [`place`]), so which of two entries over one byte is "earlier"
/// never depends on the manifest's order.
pub(crate) fn disjoint(loader: &mut Loader<'_, '_>, pieces: Vec<Piece>) -> Vec<Piece> {
    let mut out: Vec<Piece> = Vec::new();
    let mut claimed = Extents::default();
    for piece in pieces {
        // `emit` made every piece, and its end has a u64.
        let Some(e) = piece.base.checked_add(piece.len) else {
            continue;
        };
        let s = piece.base;
        let overlapping = claimed.overlapping(s, e);
        if overlapping.is_empty() {
            claimed.insert(s, e);
            out.push(piece);
            continue;
        }
        loader.overlap(
            "a piece over bytes an earlier entry holds: the earlier one's bytes are kept",
            format!("{:#x}+{:#x} of {}", s, e - s, piece.file.display()),
        );
        for (from, to) in minus(s, e, &overlapping) {
            claimed.insert(from, to);
            out.push(Piece::new(
                from,
                to - from,
                piece.file.clone(),
                piece.offset + (from - s),
                piece.permissions,
            ));
        }
    }
    out.sort_by_key(|p| p.base);
    out
}

/// Claimed extents `[start, end)`, disjoint, by start (review I2): a claim
/// and a lookup are `O(log n)`, where the sorted `Vec` they replace moved
/// every later extent on each insert, quadratic when entries arrive in
/// descending order.
///
/// Extents that touch or overlap are merged on insert (fix round 2, review
/// N1), so no two stored extents are adjacent. `disjoint` claims the gaps a
/// piece leaves between the extents it overlaps, and those gaps merge them
/// into one: each extent is consumed once, and a later piece over the same
/// bytes meets one extent, not every one an earlier piece cut. Unmerged, a
/// row with `n` holes left `n + 1` extents that each of `n` later rows over
/// the same bytes walked again (11 s for a 1.6 MB manifest in the debug
/// build). An overlap query answers the same yes or no either way.
#[derive(Default)]
pub(crate) struct Extents(std::collections::BTreeMap<u64, u64>);

impl Extents {
    /// Claims `[start, end)` and answers `true` when it overlaps no claimed
    /// extent (touching one is not overlapping it); otherwise claims nothing
    /// and answers `false`.
    pub(crate) fn claim(&mut self, start: u64, end: u64) -> bool {
        if !self.overlapping(start, end).is_empty() {
            return false;
        }
        self.insert(start, end);
        true
    }

    /// The claimed extents that overlap `[start, end)`, by start.
    pub(crate) fn overlapping(&self, start: u64, end: u64) -> Vec<(u64, u64)> {
        let mut out = Vec::new();
        if start >= end {
            return out;
        }
        if let Some((&s, &e)) = self.0.range(..start).next_back()
            && e > start
        {
            out.push((s, e));
        }
        out.extend(self.0.range(start..end).map(|(&s, &e)| (s, e)));
        out
    }

    /// Claims `[start, end)`, merged with every claimed extent it touches or
    /// overlaps (review N1).
    pub(crate) fn insert(&mut self, start: u64, end: u64) {
        if start >= end {
            return;
        }
        let (mut s, mut e) = (start, end);
        if let Some((&before, &before_end)) = self.0.range(..start).next_back()
            && before_end >= start
        {
            s = before;
            e = e.max(before_end);
        }
        // Every extent starting in `[s, e]` joins; only the last can reach
        // past `e`, and the one after it starts past its end (no two stored
        // extents touch), so one pass takes them all.
        while let Some((&at, &at_end)) = self.0.range(s..=e).next() {
            self.0.remove(&at);
            e = e.max(at_end);
        }
        self.0.insert(s, e);
    }

    /// The stored extents, by start, for the unit test.
    #[cfg(test)]
    pub(crate) fn stored(&self) -> Vec<(u64, u64)> {
        self.0.iter().map(|(&s, &e)| (s, e)).collect()
    }
}

#[cfg(test)]
mod extents_tests {
    use super::Extents;

    /// Review N1: extents that touch or overlap merge on insert, gaps keep
    /// them apart, and `claim` answers as before.
    #[test]
    fn claims_merge_when_they_touch_and_stay_apart_across_a_gap() {
        let mut x = Extents::default();
        x.insert(10, 20);
        x.insert(30, 40);
        x.insert(50, 60);
        assert_eq!(x.stored(), [(10, 20), (30, 40), (50, 60)]);
        // A gap filled: three extents become one.
        x.insert(20, 30);
        x.insert(40, 50);
        assert_eq!(x.stored(), [(10, 60)]);
        // Overlapping and swallowing inserts.
        x.insert(5, 12);
        x.insert(58, 70);
        assert_eq!(x.stored(), [(5, 70)]);
        x.insert(0, 100);
        assert_eq!(x.stored(), [(0, 100)]);
        x.insert(200, 300);
        x.insert(150, 160);
        assert_eq!(x.stored(), [(0, 100), (150, 160), (200, 300)]);
        // `claim` and `overlapping` answer by bytes, not by how the claims
        // were split.
        assert!(!x.claim(99, 101));
        assert!(x.claim(100, 150));
        assert_eq!(x.stored(), [(0, 160), (200, 300)]);
        assert_eq!(x.overlapping(150, 250), [(0, 160), (200, 300)]);
        assert!(x.overlapping(160, 200).is_empty());
        assert!(x.claim(u64::MAX - 1, u64::MAX));
        x.insert(u64::MAX - 2, u64::MAX - 1);
        assert_eq!(x.stored().last(), Some(&(u64::MAX - 2, u64::MAX)));
    }
}
