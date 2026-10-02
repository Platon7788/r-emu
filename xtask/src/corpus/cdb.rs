//! cdb, the second tier of heap truth (task DUMP-CORPUS): running it so it
//! cannot hang or flood, and reading its `!heap` text defensively.
//!
//! # What is run
//!
//! `!heap -hl 0` (every heap at once) is **wrong** on this host's build
//! (cdb 10.0.28000.2526, ntdll 10.0.26100, measured 2026-10-02 on a K1
//! witness dump): it walks one heap's segment into another heap's memory
//! and prints "unable to read heap entry" for two heaps (the text as
//! printed is kept in `fixtures/cdb_heap_all_failure.txt`, and a test reads
//! the symptom out of it). `!heap -hl <heap>`,
//! one heap at a time, walks each correctly, and `-hl` (unlike `-a`) lists
//! the LFH's blocks. So a dump costs two runs: `!heap` lists the heaps, and
//! a script then walks each by address between `.echo` markers.
//!
//! # Bounds
//!
//! Every run has a wall-clock timeout and an output ceiling; a run that
//! reaches either is killed by the PID this process started (never by
//! image name) and reported as such, never parsed as complete. The text is
//! read line by line; a line longer than [`MAX_LINE`] is counted as
//! unparsed, not read.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// The longest line the parser reads.
pub(crate) const MAX_LINE: usize = 4096;
/// The most output one cdb run may write.
pub(crate) const MAX_OUTPUT: u64 = 256 << 20;
/// The marker the walk script echoes before each heap.
pub(crate) const MARKER: &str = "RDEX-CDB-HEAP";

/// The debugger's directory: `RDEX_CDB_DIR` (holding `x64\cdb.exe` and
/// `x86\cdb.exe`), else the Windows Kits default.
pub(crate) fn cdb_path(arch: &str) -> PathBuf {
    let root = std::env::var_os("RDEX_CDB_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Program Files (x86)\Windows Kits\10\Debuggers"));
    root.join(arch).join("cdb.exe")
}

/// The symbol path: `RDEX_CDB_SYMBOL_PATH` when it is set; else the
/// project's store, the host's older store, then a symbol-server cache
/// under the corpus. It is part of the cache key, so a changed path makes
/// the cached texts stale.
pub(crate) fn symbol_path(corpus: &Path) -> String {
    if let Some(p) = std::env::var_os("RDEX_CDB_SYMBOL_PATH") {
        return p.to_string_lossy().into_owned();
    }
    format!(
        r"D:\remu64-symbols;C:\Symbols;srv*{}*https://msdl.microsoft.com/download/symbols",
        corpus.join("sym").display()
    )
}

/// How one cdb run ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum RunOutcome {
    /// It exited by itself; its text is in the output file.
    Finished,
    /// cdb is not installed where it was looked for.
    Absent(PathBuf),
    /// It ran past the timeout and was killed (by its PID).
    TimedOut(Duration),
    /// Its output passed [`MAX_OUTPUT`] and it was killed.
    OutputOverBound,
    /// It could not be started.
    NotStarted(String),
    /// It exited by itself, but not cleanly: the exit code (an NTSTATUS
    /// when Windows ended it). Its text is not a complete answer.
    Failed(i32),
}

impl RunOutcome {
    pub(crate) fn skip_reason(&self) -> Option<String> {
        match self {
            RunOutcome::Finished => None,
            RunOutcome::Absent(p) => Some(format!("cdb absent ({})", p.display())),
            RunOutcome::TimedOut(d) => Some(format!("cdb timed out after {}s", d.as_secs())),
            RunOutcome::OutputOverBound => Some(format!("cdb output over {MAX_OUTPUT} bytes")),
            RunOutcome::NotStarted(e) => Some(format!("cdb not started: {e}")),
            RunOutcome::Failed(code) => Some(format!("cdb exited abnormally ({code:#x})")),
        }
    }
}

/// Run `cdb` with `args`, its stdout and stderr into `out`, under `timeout`
/// and [`MAX_OUTPUT`].
pub(crate) fn run(cdb: &Path, args: &[String], out: &Path, timeout: Duration) -> RunOutcome {
    if !cdb.is_file() {
        return RunOutcome::Absent(cdb.to_path_buf());
    }
    let file = match std::fs::File::create(out) {
        Ok(f) => f,
        Err(e) => return RunOutcome::NotStarted(format!("{}: {e}", out.display())),
    };
    let err = match file.try_clone() {
        Ok(f) => f,
        Err(e) => return RunOutcome::NotStarted(e.to_string()),
    };
    let mut child = match Command::new(cdb)
        .args(args)
        .stdin(Stdio::null())
        .stdout(file)
        .stderr(err)
        .spawn()
    {
        Ok(c) => c,
        Err(e) => return RunOutcome::NotStarted(e.to_string()),
    };
    let started = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                return match status.code() {
                    Some(0) => RunOutcome::Finished,
                    Some(code) => RunOutcome::Failed(code),
                    None => RunOutcome::Failed(-1),
                };
            }
            Ok(None) => {}
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return RunOutcome::NotStarted(e.to_string());
            }
        }
        let too_big = std::fs::metadata(out).is_ok_and(|m| m.len() > MAX_OUTPUT);
        let too_long = started.elapsed() > timeout;
        if too_big || too_long {
            // `Child::kill` terminates this child by its own handle: the
            // PID this process started, never one found by name.
            let _ = child.kill();
            let _ = child.wait();
            return if too_big {
                RunOutcome::OutputOverBound
            } else {
                RunOutcome::TimedOut(timeout)
            };
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// Read a run's output under the bound: `None` when it is over.
pub(crate) fn read_bounded(path: &Path) -> Result<String, String> {
    let len = std::fs::metadata(path)
        .map_err(|e| format!("{}: {e}", path.display()))?
        .len();
    if len > MAX_OUTPUT {
        return Err(format!("{}: {len} bytes, over the bound", path.display()));
    }
    let bytes = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

/// A hex number as cdb prints it: an optional `0x`, and the backtick it
/// puts between a 64-bit address's halves.
pub(crate) fn hex(token: &str) -> Option<u64> {
    let t = token.trim_start_matches("0x");
    if t.is_empty() || t.len() > 17 {
        return None;
    }
    let mut v = 0u64;
    let mut digits = 0;
    for c in t.chars() {
        if c == '`' {
            continue;
        }
        v = v.checked_mul(16)?.checked_add(c.to_digit(16)? as u64)?;
        digits += 1;
    }
    (digits > 0).then_some(v)
}

/// Which allocator `!heap` says a heap is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum CdbHeapKind {
    Nt,
    Segment,
}

/// The heaps `!heap` (no arguments) lists, with their kind: the
/// `<address>   NT Heap` / `Segment Heap` lines after its
/// `Heap Address      NT/Segment Heap` header.
pub(crate) fn parse_heap_list(text: &str) -> Vec<(u64, CdbHeapKind)> {
    let mut heaps = Vec::new();
    let mut in_list = false;
    for line in text.lines().filter(|l| l.len() <= MAX_LINE) {
        if line.contains("Heap Address") && line.contains("NT/Segment Heap") {
            in_list = true;
            continue;
        }
        if !in_list {
            continue;
        }
        let tokens: Vec<&str> = line.split_whitespace().collect();
        let kind = match tokens.as_slice() {
            [_, "NT", "Heap"] => CdbHeapKind::Nt,
            [_, "Segment", "Heap"] => CdbHeapKind::Segment,
            _ => continue,
        };
        if let Some(a) = hex(tokens[0]) {
            heaps.push((a, kind));
        }
    }
    heaps.sort_unstable();
    heaps.dedup();
    heaps
}

/// The script that walks each heap between markers, for `-cf`.
pub(crate) fn walk_script(heaps: &[u64]) -> String {
    let mut s = String::new();
    for h in heaps {
        s.push_str(&format!(".echo {MARKER} {h:x}\n!heap -hl {h:x}\n"));
    }
    s.push_str(&format!(".echo {MARKER} end\nq\n"));
    s
}

/// A block's state as cdb prints it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum CdbState {
    Busy,
    Free,
    /// A busy back-end block cdb marks `Internal`.
    Internal,
}

/// Which listing a block came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum CdbOrigin {
    Backend,
    Lfh,
    Virtual,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct CdbBlock {
    /// The address cdb prints first on the line: the block's header.
    pub address: u64,
    /// The block's size in bytes, header included (cdb's `size`).
    pub size: u64,
    pub state: CdbState,
    pub origin: CdbOrigin,
    /// The size the program asked for, `(…)` after `busy`.
    pub requested: Option<u64>,
}

/// One heap of a walk.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct CdbHeap {
    pub blocks: Vec<CdbBlock>,
    /// `(address, bytes)` of every uncommitted range listed.
    pub uncommitted: Vec<(u64, u64)>,
    /// cdb's own "unable to read" lines: its walk stopped short.
    pub read_errors: usize,
    /// Address-shaped lines this parser does not know.
    pub unparsed: usize,
    /// Why this heap is a named skip, when it is: a kind `-hl` does not
    /// list, or text that does not look like a walk at all.
    pub skip: Option<String>,
}

/// The key a dump's cached cdb text was taken under: the dump, the symbol
/// path, cdb's version, and the ntdll PDB cdb actually loaded (its
/// symbol-store directory, `<GUID><age>`), plus where the heap list came
/// from. Rendered tab-separated into `<dump>.cdb-key.txt`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CacheKey {
    pub sha256: String,
    pub symbols: String,
    pub version: String,
    /// `<GUID><age>` in upper case, or `none`.
    pub ntdll_pdb: String,
    /// `cdb` or `rdex`.
    pub list: String,
}

impl CacheKey {
    pub(crate) fn render(&self) -> String {
        format!(
            "{}\t{}\t{}\t{}\tlist={}",
            self.sha256, self.symbols, self.version, self.ntdll_pdb, self.list
        )
    }

    pub(crate) fn parse(text: &str) -> Option<CacheKey> {
        let f: Vec<&str> = text.trim_end().split('\t').collect();
        match f.as_slice() {
            [sha, symbols, version, ntdll, list] => Some(CacheKey {
                sha256: (*sha).into(),
                symbols: (*symbols).into(),
                version: (*version).into(),
                ntdll_pdb: (*ntdll).into(),
                list: list.strip_prefix("list=")?.into(),
            }),
            _ => None,
        }
    }

    /// Whether this key answers for a dump with `sha256`, under `symbols`,
    /// with the cdb of `version` (`None`: cdb is not installed, so its
    /// version cannot be checked and the cache stands as taken), and whose
    /// module list names `dump_ntdll_ids` (debug ids as `corpus_facts`
    /// writes them): cdb must have loaded one of those PDBs.
    pub(crate) fn answers(
        &self,
        sha256: &str,
        symbols: &str,
        version: Option<&str>,
        dump_ntdll_ids: &[String],
    ) -> Result<(), String> {
        if self.sha256 != sha256 {
            return Err("the cached cdb text is of another dump".into());
        }
        if self.symbols != symbols {
            return Err("the cached cdb text was taken under another symbol path".into());
        }
        if let Some(v) = version
            && v != self.version
        {
            return Err(format!(
                "the cached cdb text is of cdb version {}, this host's is {v}",
                self.version
            ));
        }
        if !dump_ntdll_ids
            .iter()
            .any(|id| store_directory(id) == self.ntdll_pdb)
        {
            return Err(format!(
                "cdb loaded ntdll PDB {}, which is none of the dump's ntdll modules",
                self.ntdll_pdb
            ));
        }
        Ok(())
    }
}

/// `5a9f4004-db80-6b50-bcbd-7b6c55417b04-1` (a debug id as `corpus_facts`
/// writes it) as a symbol store names its directory:
/// `5A9F4004DB806B50BCBD7B6C55417B041`.
pub(crate) fn store_directory(debug_id: &str) -> String {
    debug_id.replace('-', "").to_ascii_uppercase()
}

/// The symbol-store directory of the ntdll PDB cdb loaded, from its
/// `lmvm ntdll` line: `ntdll (pdb symbols) <store>\ntdll.pdb\<GUIDage>\ntdll.pdb`.
pub(crate) fn loaded_ntdll_pdb(text: &str) -> Option<String> {
    text.lines().filter(|l| l.len() <= MAX_LINE).find_map(|l| {
        let t: Vec<&str> = l.split_whitespace().collect();
        let i = t.iter().position(|w| *w == "ntdll")?;
        if t.get(i + 1..i + 3)? != ["(pdb", "symbols)"] {
            return None;
        }
        // `...\ntdll.pdb\<GUIDage>\ntdll.pdb` (or `wntdll.pdb`).
        let path = t.get(i + 3)?;
        let mut parts = path.rsplit(['\\', '/']);
        let file = parts.next()?;
        let dir = parts.next()?;
        (file.to_ascii_lowercase().ends_with("ntdll.pdb")
            && dir.len() > 32
            && dir.chars().all(|c| c.is_ascii_hexdigit()))
        .then(|| dir.to_ascii_uppercase())
    })
}

/// This host's cdb version as `cdb -version` prints it, in the form of its
/// banner line (`10.0.28000.2526 AMD64`), or `None` when cdb is absent.
pub(crate) fn installed_version(exe: &Path) -> Option<String> {
    let out = std::env::temp_dir().join(format!("xtask-cdb-version-{}.txt", std::process::id()));
    let outcome = run(exe, &["-version".into()], &out, Duration::from_secs(60));
    let text = std::fs::read_to_string(&out).ok();
    let _ = std::fs::remove_file(&out);
    if outcome != RunOutcome::Finished {
        return None;
    }
    // `cdb version 10.0.28000.2526`; the banner adds the machine.
    let v = text?
        .lines()
        .find_map(|l| l.trim().strip_prefix("cdb version ").map(str::to_string))?;
    let machine = if exe
        .parent()
        .and_then(Path::file_name)
        .is_some_and(|n| n == "x86")
    {
        "X86"
    } else {
        "AMD64"
    };
    Some(format!("{v} {machine}"))
}

/// cdb's version, from its `Microsoft (R) Windows Debugger Version` line.
pub(crate) fn version_line(text: &str) -> Option<String> {
    text.lines()
        .filter(|l| l.len() <= MAX_LINE)
        .find_map(|l| {
            l.trim()
                .strip_prefix("Microsoft (R) Windows Debugger Version ")
        })
        .map(|v| v.trim().to_string())
}

/// Whether the walk script ran to its end: its `RDEX-CDB-HEAP end` marker
/// was echoed. A walk without it was cut short.
pub(crate) fn walk_complete(text: &str) -> bool {
    let end = format!("{MARKER} end");
    text.lines()
        .filter(|l| l.len() <= MAX_LINE)
        .any(|l| l.trim() == end)
}

/// The walk of every heap between the script's markers, by heap address.
pub(crate) fn parse_walk(text: &str) -> BTreeMap<u64, CdbHeap> {
    let mut heaps: BTreeMap<u64, CdbHeap> = BTreeMap::new();
    let mut current: Option<u64> = None;
    let mut in_virtual = false;
    let mut saw_entries_header = false;
    let finish = |heaps: &mut BTreeMap<u64, CdbHeap>, h: Option<u64>, saw: bool| {
        if let Some(h) = h
            && let Some(heap) = heaps.get_mut(&h)
            && heap.skip.is_none()
            && !saw
        {
            heap.skip = Some("no `Heap entries` section (not an NT heap walk)".into());
        }
    };
    for raw in text.lines() {
        if raw.len() > MAX_LINE {
            if let Some(h) = current {
                heaps.entry(h).or_default().unparsed += 1;
            }
            continue;
        }
        let line = raw.trim();
        // The marker line; cdb also echoes the command, which is not it.
        if let Some(rest) = line.strip_prefix(MARKER) {
            finish(&mut heaps, current, saw_entries_header);
            let rest = rest.trim();
            current = if rest == "end" { None } else { hex(rest) };
            if let Some(h) = current {
                heaps.entry(h).or_default();
            }
            in_virtual = false;
            saw_entries_header = false;
            continue;
        }
        let Some(h) = current else { continue };
        let heap = heaps.entry(h).or_default();
        if line.contains("Segment Heap") || line.contains("SEGMENT_HEAP") {
            heap.skip
                .get_or_insert_with(|| "a segment heap: `!heap -hl` lists the NT heap only".into());
            continue;
        }
        if line.starts_with("HEAPEXT:") || line.contains("invalid option") {
            heap.skip
                .get_or_insert_with(|| format!("cdb refused: {line}"));
            continue;
        }
        if line.starts_with("Virtual Alloc List:") {
            in_virtual = true;
            continue;
        }
        if line.starts_with("Uncommitted ranges:") || line.starts_with("FreeList") {
            in_virtual = false;
            continue;
        }
        if line.starts_with("Heap entries for") {
            in_virtual = false;
            saw_entries_header = true;
            continue;
        }
        if line.contains("unable to read") {
            heap.read_errors += 1;
            continue;
        }
        let mut tokens = line.split_whitespace();
        let Some(first) = tokens.next() else { continue };
        // Only lines that start with `<address>:` are entries.
        let Some(address) = first.strip_suffix(':').and_then(hex) else {
            continue;
        };
        let rest: Vec<&str> = tokens.collect();
        // The heap's own index line, `  3:   1c782c60000`.
        if rest.len() == 1 && first[..first.len() - 1].chars().all(|c| c.is_ascii_digit()) {
            continue;
        }
        match parse_entry(address, &rest, in_virtual) {
            Some(Entry::Block(b)) => heap.blocks.push(b),
            Some(Entry::Uncommitted(bytes)) => heap.uncommitted.push((address, bytes)),
            Some(Entry::Listing) => {}
            None => heap.unparsed += 1,
        }
    }
    finish(&mut heaps, current, saw_entries_header);
    heaps
}

enum Entry {
    Block(CdbBlock),
    Uncommitted(u64),
    /// A line of the header's uncommitted-range list
    /// (`<address>: 0000d000  (53248 bytes)`): the same ranges the entry
    /// listing names, not read twice.
    Listing,
}

/// `(…)` with a hex number inside.
fn requested(tokens: &[&str]) -> Option<u64> {
    tokens.iter().find_map(|t| {
        let t = t.trim_end_matches(',');
        t.strip_prefix('(')?.strip_suffix(')').and_then(hex)
    })
}

fn parse_entry(address: u64, rest: &[&str], in_virtual: bool) -> Option<Entry> {
    match rest {
        // `<address>:      0000d000      - uncommitted bytes.`
        [size, "-", "uncommitted", "bytes."] => Some(Entry::Uncommitted(hex(size)?)),
        [size, paren, "bytes)"] if paren.starts_with('(') && hex(size).is_some() => {
            Some(Entry::Listing)
        }
        // A virtual block: `<address>: 0140007b [commited 1401000, unused f85] - busy (b), tail fill`.
        // The first number is the program's size (measured: the witness's
        // 20 MiB + 123 block prints 0140007b), the `commited` one the
        // block's extent; the `(b)` after `busy` is not a size.
        [user, commit, committed, ..] if in_virtual || commit.starts_with("[commit") => {
            if *commit != "[commited" && *commit != "[committed" {
                return None;
            }
            rest.iter().position(|t| *t == "busy")?;
            Some(Entry::Block(CdbBlock {
                address,
                size: hex(committed.trim_end_matches(','))?,
                state: CdbState::Busy,
                origin: CdbOrigin::Virtual,
                requested: Some(hex(user)?),
            }))
        }
        // A back-end block: `<address>: <psize> . <size> [<flags>] - busy (<n>)[, user flags (n)][ Internal]`
        // or, free, `<address>: <psize> . <size> [<flags>]` with nothing after (or `- free`).
        [psize, ".", size, flags, tail @ ..] if flags.starts_with('[') && hex(psize).is_some() => {
            let size = hex(size)?;
            let state = match tail {
                [] | ["-", "free", ..] => CdbState::Free,
                ["-", "busy", more @ ..] => {
                    if more.contains(&"Internal") {
                        CdbState::Internal
                    } else {
                        CdbState::Busy
                    }
                }
                _ => return None,
            };
            Some(Entry::Block(CdbBlock {
                address,
                size,
                state,
                origin: CdbOrigin::Backend,
                requested: (state != CdbState::Free).then(|| requested(tail)).flatten(),
            }))
        }
        // An LFH block: `<address>: <size> - busy (<n>)` or `- free`.
        [size, "-", state, tail @ ..] => {
            let state = match *state {
                "busy" => CdbState::Busy,
                "free" => CdbState::Free,
                _ => return None,
            };
            Some(Entry::Block(CdbBlock {
                address,
                size: hex(size)?,
                state,
                origin: CdbOrigin::Lfh,
                requested: (state == CdbState::Busy).then(|| requested(tail)).flatten(),
            }))
        }
        _ => None,
    }
}

/// Whether cdb said it found no symbols for ntdll: its heap walk is then
/// not the extension's, and the run is a named skip.
pub(crate) fn lacks_ntdll_symbols(text: &str) -> bool {
    text.lines().filter(|l| l.len() <= MAX_LINE).any(|l| {
        let l = l.to_ascii_lowercase();
        (l.contains("symbol file could not be found") || l.contains("symbols could not be loaded"))
            && l.contains("ntdll")
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `!heap` with no arguments over the x64 witness dump (captured
    /// 2026-10-02, cdb 10.0.28000.2526), cut to the listing.
    const LIST: &str = include_str!("fixtures/cdb_heap_list.txt");
    /// The walk script's output over the same dump, cut to two heaps: an
    /// LFH heap (back-end, LFH, virtual and uncommitted lines) and a small
    /// heap with a free block.
    const WALK: &str = include_str!("fixtures/cdb_heap_walk.txt");

    #[test]
    fn the_heap_list_is_read_from_the_witness_capture() {
        let heaps = parse_heap_list(LIST);
        assert_eq!(heaps.len(), 8, "{heaps:x?}");
        assert!(
            heaps
                .iter()
                .all(|&(h, k)| h & 0xffff == 0 && k == CdbHeapKind::Nt),
            "NT heaps, 64 KiB aligned: {heaps:x?}"
        );
        let segment = "        Heap Address      NT/Segment Heap\n\n    000001c782c70000         Segment Heap\n    garbage\n";
        assert_eq!(
            parse_heap_list(segment),
            vec![(0x1c782c70000, CdbHeapKind::Segment)]
        );
        assert!(
            parse_heap_list("    0000027625df0000              NT Heap\n").is_empty(),
            "no header, no list"
        );
    }

    #[test]
    fn the_walk_is_read_from_the_witness_capture() {
        let walk = parse_walk(WALK);
        assert_eq!(walk.len(), 2, "{:?}", walk.keys());
        let mut origins = std::collections::BTreeSet::new();
        let mut states = std::collections::BTreeSet::new();
        for heap in walk.values() {
            assert_eq!(heap.unparsed, 0, "every entry line is known");
            assert_eq!(heap.read_errors, 0);
            assert!(heap.skip.is_none(), "{:?}", heap.skip);
            assert!(!heap.uncommitted.is_empty());
            for b in &heap.blocks {
                origins.insert(b.origin);
                states.insert(b.state);
                assert!(b.size > 0);
                if b.state == CdbState::Busy {
                    assert!(b.requested.is_some(), "{b:?}");
                }
            }
        }
        assert_eq!(
            origins.into_iter().collect::<Vec<_>>(),
            vec![CdbOrigin::Backend, CdbOrigin::Lfh, CdbOrigin::Virtual]
        );
        // The 20 MiB + 123 block: the extent is the commit, the program's
        // size the first number.
        let big = walk
            .values()
            .flat_map(|h| &h.blocks)
            .find(|b| b.address == 0x276265e3000)
            .expect("the large virtual block");
        assert_eq!((big.size, big.requested), (0x1401000, Some(0x140007b)));
        assert_eq!(
            states.into_iter().collect::<Vec<_>>(),
            vec![CdbState::Busy, CdbState::Free, CdbState::Internal]
        );
    }

    #[test]
    fn hostile_walk_text_is_counted_not_trusted() {
        // A cut walk, a garbage entry line, a line over the bound, a cdb
        // refusal, a segment heap, and a heap with no entries section.
        let long = format!("        1000: {}", "0".repeat(MAX_LINE));
        let text = format!(
            "{MARKER} 10000\n    Heap entries for Segment00 in Heap 10000\n        10000: 00000 . 00740 [101] - busy (73f)\n        10740: zz . 00110 [101] - busy\n{long}\n            unable to read heap entry at 1c7830c84a0\n{MARKER} 20000\nHEAPEXT: !heap invalid option flag '-l'\n{MARKER} 30000\n    Segment Heap at 30000\n{MARKER} 40000\n    nothing here\n{MARKER} end\n"
        );
        let walk = parse_walk(&text);
        let a = &walk[&0x10000];
        assert_eq!(a.blocks.len(), 1);
        assert_eq!(a.unparsed, 2, "the garbage line and the long one");
        assert_eq!(a.read_errors, 1);
        assert!(walk[&0x20000].skip.as_deref().unwrap().contains("refused"));
        assert!(
            walk[&0x30000]
                .skip
                .as_deref()
                .unwrap()
                .contains("segment heap")
        );
        assert!(
            walk[&0x40000]
                .skip
                .as_deref()
                .unwrap()
                .contains("no `Heap entries`")
        );
    }

    #[test]
    fn cdb_numbers_with_backticks_and_bounds() {
        assert_eq!(hex("000001c7`82c70000"), Some(0x1c782c70000));
        assert_eq!(hex("0x10"), Some(0x10));
        assert_eq!(hex(""), None);
        assert_eq!(hex("ffffffffffffffffff"), None);
        assert_eq!(hex("12g"), None);
    }

    #[test]
    fn the_script_walks_each_heap_between_markers() {
        let s = walk_script(&[0x1000, 0x2000]);
        assert!(s.contains("!heap -hl 1000\n") && s.contains("!heap -hl 2000\n"));
        assert!(s.ends_with(&format!(".echo {MARKER} end\nq\n")));
        assert!(!s.contains("!heap -hl 0\n"), "never every heap at once");
    }

    /// `!heap; lmvm ntdll` over the x64 witness dump (2026-10-02): cdb's
    /// version line, the heap list, and the ntdll PDB it loaded.
    const LMVM: &str = include_str!("fixtures/cdb_heap_list_lmvm.txt");

    #[test]
    fn the_loaded_ntdll_pdb_and_the_version_are_read() {
        assert_eq!(
            loaded_ntdll_pdb(LMVM).as_deref(),
            Some("5A9F4004DB806B50BCBD7B6C55417B041")
        );
        assert_eq!(version_line(LMVM).as_deref(), Some("10.0.28000.2526 AMD64"));
        assert_eq!(
            store_directory("5a9f4004-db80-6b50-bcbd-7b6c55417b04-1"),
            "5A9F4004DB806B50BCBD7B6C55417B041"
        );
        // Without symbols, or deferred, there is no loaded PDB.
        let none = "00007ffe`5a320000 00007ffe`5a587000 ntdll (export symbols) ntdll.dll\n";
        assert_eq!(loaded_ntdll_pdb(none), None);
        assert_eq!(parse_heap_list(LMVM).len(), 8);
    }

    /// A cached text answers only for the same dump, symbols, cdb version,
    /// and an ntdll PDB the dump itself names.
    #[test]
    fn a_cache_key_answers_only_for_its_dump_symbols_cdb_and_ntdll() {
        let key = CacheKey {
            sha256: "ab".into(),
            symbols: "S".into(),
            version: "10.0.28000.2526 AMD64".into(),
            ntdll_pdb: "5A9F4004DB806B50BCBD7B6C55417B041".into(),
            list: "cdb".into(),
        };
        assert_eq!(CacheKey::parse(&key.render()), Some(key.clone()));
        let ids = vec!["5a9f4004-db80-6b50-bcbd-7b6c55417b04-1".to_string()];
        assert!(
            key.answers("ab", "S", Some("10.0.28000.2526 AMD64"), &ids)
                .is_ok()
        );
        assert!(
            key.answers("ab", "S", None, &ids).is_ok(),
            "cdb absent: the version stands as taken"
        );
        for (sha, sym, ver, ids, why) in [
            (
                "cd",
                "S",
                Some("10.0.28000.2526 AMD64"),
                ids.clone(),
                "dump",
            ),
            (
                "ab",
                "T",
                Some("10.0.28000.2526 AMD64"),
                ids.clone(),
                "symbol",
            ),
            (
                "ab",
                "S",
                Some("10.0.29000.1 AMD64"),
                ids.clone(),
                "version",
            ),
            (
                "ab",
                "S",
                Some("10.0.28000.2526 AMD64"),
                vec!["00000000-0000-0000-0000-000000000000-1".to_string()],
                "ntdll",
            ),
        ] {
            let e = key.answers(sha, sym, ver, &ids).unwrap_err();
            assert!(e.contains(why), "{why}: {e}");
        }
        let none = CacheKey {
            ntdll_pdb: "none".into(),
            ..key
        };
        assert!(
            none.answers("ab", "S", None, &ids)
                .unwrap_err()
                .contains("ntdll")
        );
    }

    /// Why the walk goes one heap at a time: `!heap -hl 0` as this host's
    /// cdb printed it (fixture header: version and symptom). Read as the
    /// per-heap walk would read it, heap 3's back-end entries lie in none of
    /// heap 3's own segments, and heap 4's walk stops on a read error.
    #[test]
    fn every_heap_at_once_walks_one_heap_into_another_as_captured() {
        let text = include_str!("fixtures/cdb_heap_all_failure.txt");
        assert!(text.starts_with("# cdb 10.0.28000.2526"));
        // A marker before each heap's index line (`  3:   <heap>`), as the
        // per-heap script would echo it.
        let mut marked = String::new();
        for line in text.lines() {
            let t: Vec<&str> = line.split_whitespace().collect();
            if let [index, heap] = t.as_slice()
                && index.ends_with(':')
                && index[..index.len() - 1].chars().all(|c| c.is_ascii_digit())
            {
                marked.push_str(&format!("{MARKER} {heap}\n"));
            }
            marked.push_str(line);
            marked.push('\n');
        }
        marked.push_str(&format!("{MARKER} end\n"));
        let walk = parse_walk(&marked);
        let own = [
            (0x1c782c60000u64, 0x1c782c6f000u64),
            (0x1c784970000, 0x1c784a6f000),
            (0x1c784a70000, 0x1c784c6f000),
        ];
        let backend: Vec<&CdbBlock> = walk[&0x1c782c60000]
            .blocks
            .iter()
            .filter(|b| b.origin == CdbOrigin::Backend)
            .collect();
        assert!(!backend.is_empty());
        assert!(
            backend
                .iter()
                .all(|b| !own.iter().any(|&(s, e)| b.address >= s && b.address < e)),
            "heap 3's entries are another heap's: {backend:x?}"
        );
        assert_eq!(walk[&0x1c785130000].read_errors, 1);
    }

    /// A walk is complete only when its end marker was echoed; the
    /// command line cdb echoes (`0:000> .echo RDEX-CDB-HEAP end`) is not it.
    #[test]
    fn a_walk_without_its_end_marker_is_not_complete() {
        assert!(
            walk_complete(WALK),
            "the captured walk ends with its marker"
        );
        let cut = WALK.replace(&format!("{MARKER} end"), "");
        assert!(!walk_complete(&cut), "a walk cut before its end marker");
        let echoed_only = format!("0:000> .echo {MARKER} end\n");
        assert!(
            !walk_complete(&echoed_only),
            "the echoed command is not the marker"
        );
    }

    /// A run that exits by itself but not cleanly is not `Finished`.
    #[test]
    #[cfg(windows)]
    fn a_run_that_exits_abnormally_is_not_finished() {
        let dir = std::env::temp_dir().join(format!("xtask-cdb-exit-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let cmd = PathBuf::from(r"C:\Windows\System32\cmd.exe");
        if !cmd.is_file() {
            return;
        }
        let outcome = run(
            &cmd,
            &["/d".into(), "/c".into(), "exit 3".into()],
            &dir.join("out.txt"),
            Duration::from_secs(60),
        );
        assert_eq!(outcome, RunOutcome::Failed(3));
        assert!(outcome.skip_reason().unwrap().contains("abnormally"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A run that outlives its timeout is killed by its own handle and
    /// reported, never read as finished. `ping` is a std Windows tool that
    /// waits as long as it is told.
    #[test]
    #[cfg(windows)]
    fn a_run_past_its_timeout_is_killed_and_named() {
        let dir = std::env::temp_dir().join(format!("xtask-cdb-timeout-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let out = dir.join("out.txt");
        let ping = PathBuf::from(r"C:\Windows\System32\PING.EXE");
        if !ping.is_file() {
            return;
        }
        let started = Instant::now();
        let outcome = run(
            &ping,
            &["-n".into(), "600".into(), "127.0.0.1".into()],
            &out,
            Duration::from_millis(500),
        );
        assert!(matches!(outcome, RunOutcome::TimedOut(_)), "{outcome:?}");
        // The outcome is the assertion. The clock only bounds the kill
        // with a generous margin: under load, spawning and the 100 ms polls
        // stretch, and a test that times the scheduler is a flaky one.
        assert!(started.elapsed() < Duration::from_millis(500) + Duration::from_secs(120));
        assert!(outcome.skip_reason().unwrap().contains("timed out"));
        let absent = run(&dir.join("no-cdb.exe"), &[], &out, Duration::from_secs(1));
        assert!(matches!(absent, RunOutcome::Absent(_)));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
