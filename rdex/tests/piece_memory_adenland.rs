//! R37's own checks of `PieceMemory`, and the unsafe rule's measured-win
//! clause, over a dumper's folder (task ARCH-AUDIT-2a1; off-line, the folder
//! is not in the repository).
//!
//! The pieces are built from the folder's file names — `region_<BASE16>_<SIZE8>_<PROT>.bin`
//! — and its module files, each at the `ImageBase` its own header holds (a v1
//! folder rewrites it to the load base). A test helper, not task 2a2's
//! parser: a module file that runs into the next piece is cut there, and
//! counted.
//!
//! # Fix round 2: the measurement that decides the `unsafe` (Part 1)
//!
//! One process per run, chosen by two variables:
//!
//! * `RDEX_PIECES_BACKING=mapped`: `PieceMemory::map` (on a local fixed disk,
//!   every file mapped); `=windowed`: the same pieces through the safe
//!   backing, the bounded cache of file windows `PieceMemory` uses wherever
//!   it does not map (`rdex/src/piece_memory/window.rs`, compiled into this
//!   test from the same file), shaped by `RDEX_WINDOW_PAGE` (bytes, default
//!   65536) and `RDEX_WINDOW_COUNT` (default 512). It lends nothing; every
//!   read is a copy.
//! * `RDEX_PIECES_WORKLOAD`, scattered access, worst first:
//!   * `w1`, image facts over a module and its neighbours: rdex's pointer
//!     tables (`pointer_tables_from_memory`) and data map
//!     (`data_map_of_memory`) of `Engine.dll` and `Core.dll`, then a chase
//!     of every pointer-aligned slot of the `.rdata` and `.data` of every
//!     module, 8 bytes per read, into what it points at and once more (into
//!     the heap pieces), in pointer order;
//!   * `w2`, heaps and data maps interleaved: per module larger than 1 MiB,
//!     its data map, then a walk of the next sixteenth of the `RW` region
//!     pieces the way a heap walker steps entry headers (8 bytes, then a hop
//!     the header's low bits give, 8 to 8 KiB). rdex's own heap walker has no
//!     door over a pieces memory (it reads a minidump, through
//!     `HeapBytes`, which lends slices), so this is its access shape, not it;
//!   * `w3`, listing-style jumps: 200,000 reads of 256 bytes at seeded
//!     points of the code sections of every module, and for each, up to four
//!     64-byte reads at the module-data or piece addresses its words name
//!     (strings, globals);
//!   * `scan`, every byte of every piece, in order (fix round 1's).
//!
//! It prints the process's private bytes (`PrivateUsage`) before the
//! backing, after it, and after the workload, the peak commit
//! (`PeakPagefileUsage`), the workload's wall time and a digest of what it
//! read and found, which must be equal across backings.
//!
//! `RDEX_ADENLAND_FOLDER=<dir> RDEX_PIECES_BACKING=mapped RDEX_PIECES_WORKLOAD=w1
//! cargo test --release -p rdex --test piece_memory_adenland -- --ignored
//! --nocapture`, each backing and workload its own process, interleaved.
//! Under `--ignored` a missing `RDEX_ADENLAND_FOLDER` is a failure, not a
//! pass. R37's threshold is asserted for the mapped backing's `scan`.

#![cfg(windows)]

#[path = "../src/piece_memory/window.rs"]
#[allow(dead_code)]
mod window;

use std::path::{Path, PathBuf};

use rdex::piece_memory::{AddressWidth, Piece, PieceMemory};
use remu64::Permission;
use remu64::memory::{MemoryRegionMut, MemoryRegionRef, MemoryTrait, Stretch};

#[repr(C)]
#[derive(Default)]
struct Counters {
    cb: u32,
    page_fault_count: u32,
    peak_working_set: usize,
    working_set: usize,
    quota_peak_paged_pool: usize,
    quota_paged_pool: usize,
    quota_peak_non_paged_pool: usize,
    quota_non_paged_pool: usize,
    pagefile_usage: usize,
    peak_pagefile_usage: usize,
    private_usage: usize,
}

unsafe extern "system" {
    fn GetCurrentProcess() -> *mut std::ffi::c_void;
    fn K32GetProcessMemoryInfo(
        process: *mut std::ffi::c_void,
        counters: *mut Counters,
        size: u32,
    ) -> i32;
}

fn counters() -> Counters {
    let mut counters = Counters {
        cb: std::mem::size_of::<Counters>() as u32,
        ..Counters::default()
    };
    // SAFETY: this process's pseudo-handle and a counters struct of the size given.
    let ok = unsafe { K32GetProcessMemoryInfo(GetCurrentProcess(), &mut counters, counters.cb) };
    assert!(ok != 0, "K32GetProcessMemoryInfo");
    counters
}

fn private_bytes() -> usize {
    counters().private_usage
}

/// A module of the folder: its name, base and length.
#[derive(Clone)]
struct Module {
    name: String,
    base: u64,
    len: u64,
}

/// The folder's pieces, its modules, and how many module files were cut at
/// the next piece.
fn pieces_of(folder: &Path) -> (Vec<Piece>, Vec<Module>, usize) {
    let mut pieces = Vec::new();
    let mut modules = Vec::new();
    for entry in std::fs::read_dir(folder).expect("the folder") {
        let path = entry.unwrap().path();
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        if let Some(rest) = name.strip_prefix("region_") {
            let mut parts = rest.split('_');
            let base = u64::from_str_radix(parts.next().unwrap(), 16).unwrap();
            let size = u64::from_str_radix(parts.next().unwrap(), 16).unwrap();
            let permissions = if name.ends_with("_RW.bin") {
                Permission::READ | Permission::WRITE
            } else {
                Permission::READ
            };
            pieces.push(Piece::new(base, size, &path, 0, permissions));
        } else if name.ends_with(".json") {
            continue;
        } else {
            let mut head = vec![0u8; 0x400];
            {
                use std::io::Read as _;
                let mut file = std::fs::File::open(&path).unwrap();
                let n = file.read(&mut head).unwrap();
                head.truncate(n);
            }
            let Some(e_lfanew) = head
                .get(0x3c..0x40)
                .map(|b| u32::from_le_bytes(b.try_into().unwrap()) as usize)
            else {
                continue;
            };
            let base = match head.get(e_lfanew + 24..e_lfanew + 26) {
                Some([0x0b, 0x01]) => u64::from(u32::from_le_bytes(
                    head[e_lfanew + 52..e_lfanew + 56].try_into().unwrap(),
                )),
                Some([0x0b, 0x02]) => {
                    u64::from_le_bytes(head[e_lfanew + 48..e_lfanew + 56].try_into().unwrap())
                }
                _ => continue,
            };
            let len = std::fs::metadata(&path).unwrap().len();
            pieces.push(Piece::new(base, len, &path, 0, Permission::READ));
            modules.push(Module { name, base, len });
        }
    }
    pieces.sort_by_key(|piece| piece.base);
    let mut cut = 0;
    for index in 0..pieces.len().saturating_sub(1) {
        let next = pieces[index + 1].base;
        if pieces[index].base + pieces[index].len > next {
            pieces[index].len = next - pieces[index].base;
            cut += 1;
        }
    }
    pieces.retain(|piece| piece.len > 0);
    for module in &mut modules {
        if let Some(piece) = pieces.iter().find(|p| p.base == module.base) {
            module.len = piece.len;
        }
    }
    modules.sort_by_key(|m| m.base);
    (pieces, modules, cut)
}

/// The safe backing: `PieceMemory`'s windows over the same pieces, never a
/// map. Lends nothing.
struct Windowed {
    pieces: Vec<Piece>,
    file_of: Vec<usize>,
    files: Vec<(std::fs::File, u64)>,
    windows: window::Windows,
}

impl Windowed {
    fn new(pieces: Vec<Piece>, page: u64, count: usize) -> Self {
        let mut paths: Vec<PathBuf> = Vec::new();
        let mut index = std::collections::HashMap::new();
        let file_of = pieces
            .iter()
            .map(|piece| {
                *index.entry(piece.file.clone()).or_insert_with(|| {
                    paths.push(piece.file.clone());
                    paths.len() - 1
                })
            })
            .collect();
        let files = paths
            .iter()
            .map(|path| {
                let file = std::fs::File::open(path).unwrap();
                let len = file.metadata().unwrap().len();
                (file, len)
            })
            .collect();
        Windowed {
            pieces,
            file_of,
            files,
            windows: window::Windows::new(page, count),
        }
    }

    fn piece_at(&self, addr: u64) -> Option<usize> {
        let index = self
            .pieces
            .partition_point(|p| p.base <= addr)
            .checked_sub(1)?;
        (addr < self.pieces[index].base + self.pieces[index].len).then_some(index)
    }
}

impl MemoryTrait for Windowed {
    fn find_region(&self, _addr: u64) -> Option<MemoryRegionRef<'_>> {
        None
    }
    fn read(&self, addr: u64, buf: &mut [u8]) -> remu64::Result<()> {
        let mut done = 0usize;
        while done < buf.len() {
            let at = addr + done as u64;
            let rest = buf.len() - done;
            let unmapped = || remu64::EmulatorError::UnmappedMemory {
                address: at,
                size: rest,
                kind: remu64::AccessKind::Read,
            };
            let index = self.piece_at(at).ok_or_else(unmapped)?;
            let piece = &self.pieces[index];
            let n = ((piece.base + piece.len - at) as usize).min(buf.len() - done);
            let file = self.file_of[index];
            let (handle, len) = &self.files[file];
            let fill = |offset: u64, out: &mut [u8]| -> Result<(), String> {
                let mut filled = 0;
                while filled < out.len() {
                    let got = std::os::windows::fs::FileExt::seek_read(
                        handle,
                        &mut out[filled..],
                        offset + filled as u64,
                    )
                    .map_err(|e| e.to_string())?;
                    if got == 0 {
                        return Err("short".into());
                    }
                    filled += got;
                }
                Ok(())
            };
            self.windows
                .read(
                    file,
                    *len,
                    piece.offset + (at - piece.base),
                    &mut buf[done..done + n],
                    &fill,
                )
                .map_err(|_| unmapped())?;
            done += n;
        }
        Ok(())
    }
    fn stretch_at(&self, addr: u64) -> Stretch {
        match self.piece_at(addr) {
            Some(index) => Stretch::Held {
                end: self.pieces[index].base + self.pieces[index].len,
            },
            None => Stretch::Absent {
                end: self
                    .pieces
                    .get(self.pieces.partition_point(|p| p.base <= addr))
                    .map_or(u64::MAX, |p| p.base),
            },
        }
    }
    fn find_region_mut(&mut self, _addr: u64) -> Option<MemoryRegionMut<'_>> {
        None
    }
    fn permissions(&self, addr: u64) -> remu64::Result<Permission> {
        self.piece_at(addr)
            .map(|index| self.pieces[index].permissions)
            .ok_or(remu64::EmulatorError::UnmappedMemory {
                address: addr,
                size: 1,
                kind: remu64::AccessKind::Read,
            })
    }
    fn map(&mut self, _: u64, _: usize, _: Permission) -> remu64::Result<()> {
        unreachable!()
    }
    fn unmap(&mut self, _: u64, _: usize) -> remu64::Result<()> {
        unreachable!()
    }
    fn protect(&mut self, _: u64, _: usize, _: Permission) -> remu64::Result<()> {
        unreachable!()
    }
}

/// A fold of what a workload read and found, equal across backings.
#[derive(Default)]
struct Digest {
    value: u64,
    reads: u64,
    failed: u64,
}

impl Digest {
    fn add(&mut self, value: u64) {
        self.value = (self.value ^ value).wrapping_mul(0x100_0000_01b3);
    }
    fn bytes(&mut self, bytes: &[u8]) {
        for chunk in bytes.chunks(8) {
            let mut word = [0u8; 8];
            word[..chunk.len()].copy_from_slice(chunk);
            self.add(u64::from_le_bytes(word));
        }
    }
    /// One read of `len` bytes at `at`, folded; its first word if it read.
    fn read(&mut self, memory: &dyn MemoryTrait, at: u64, buf: &mut [u8]) -> bool {
        self.reads += 1;
        if memory.read(at, buf).is_ok() {
            self.bytes(buf);
            true
        } else {
            self.failed += 1;
            false
        }
    }
}

/// A section of a module as its captured headers give it.
struct Section {
    name: String,
    start: u64,
    len: u64,
    characteristics: u32,
}

fn sections(memory: &dyn MemoryTrait, base: u64) -> Vec<Section> {
    let mut head = [0u8; 0x1000];
    if memory.read(base, &mut head).is_err() {
        return Vec::new();
    }
    let e_lfanew = u32::from_le_bytes(head[0x3c..0x40].try_into().unwrap()) as usize;
    if e_lfanew + 0x18 > head.len() {
        return Vec::new();
    }
    let count = u16::from_le_bytes(head[e_lfanew + 6..e_lfanew + 8].try_into().unwrap()) as usize;
    let optional =
        u16::from_le_bytes(head[e_lfanew + 20..e_lfanew + 22].try_into().unwrap()) as usize;
    let table = e_lfanew + 24 + optional;
    (0..count)
        .filter_map(|i| {
            let s = head.get(table + i * 40..table + i * 40 + 40)?;
            let name = String::from_utf8_lossy(&s[..8])
                .trim_end_matches('\0')
                .to_string();
            let vsize = u32::from_le_bytes(s[8..12].try_into().unwrap()) as u64;
            let rva = u32::from_le_bytes(s[12..16].try_into().unwrap()) as u64;
            let characteristics = u32::from_le_bytes(s[36..40].try_into().unwrap());
            Some(Section {
                name,
                start: base + rva,
                len: vsize,
                characteristics,
            })
        })
        .collect()
}

/// rdex's pointer tables and data map of the module at `base`, folded.
fn image_facts(memory: &dyn MemoryTrait, base: u64, digest: &mut Digest) {
    match rdex::pointer_tables_from_memory(memory, base, None, &[]) {
        Ok(tables) => {
            digest.add(tables.len() as u64);
            for table in &tables {
                digest.add(table.va);
                digest.add(table.slots.len() as u64);
            }
        }
        Err(_) => digest.add(0xdead),
    }
    match rdex::data_map::data_map_of_memory(
        memory,
        base,
        &rdex::data_map::DataMapInputs::new(),
        &rdex::data_map::DataMapOptions::new(),
    ) {
        Ok(map) => digest.add(map.items().len() as u64),
        Err(_) => digest.add(0xbeef),
    }
}

/// W1: facts of Engine.dll and Core.dll, then the pointer chase.
fn w1(memory: &dyn MemoryTrait, modules: &[Module], digest: &mut Digest) {
    for wanted in ["engine.dll", "core.dll"] {
        let module = modules
            .iter()
            .find(|m| m.name.eq_ignore_ascii_case(wanted))
            .unwrap_or_else(|| panic!("{wanted} is in the folder"));
        image_facts(memory, module.base, digest);
    }
    let held = |at: u64| matches!(memory.stretch_at(at), Stretch::Held { .. });
    let mut word = [0u8; 8];
    for module in modules {
        for section in sections(memory, module.base) {
            if section.name != ".rdata" && section.name != ".data" {
                continue;
            }
            let mut slot = section.start;
            while slot + 8 <= section.start + section.len {
                if digest.read(memory, slot, &mut word) {
                    let first = u64::from(u32::from_le_bytes(word[..4].try_into().unwrap()));
                    if first > 0x10000 && held(first) && digest.read(memory, first, &mut word) {
                        let second = u64::from(u32::from_le_bytes(word[..4].try_into().unwrap()));
                        if second > 0x10000 && held(second) {
                            digest.read(memory, second, &mut word);
                        }
                    }
                }
                slot += 4;
            }
        }
    }
}

/// W2: per module above 1 MiB, its data map, then a sixteenth of the RW
/// pieces walked header by header.
fn w2(memory: &dyn MemoryTrait, pieces: &[Piece], modules: &[Module], digest: &mut Digest) {
    let heaps: Vec<&Piece> = pieces
        .iter()
        .filter(|p| p.permissions.contains(Permission::WRITE))
        .collect();
    let big: Vec<&Module> = modules.iter().filter(|m| m.len > 1 << 20).collect();
    let share = heaps.len().div_ceil(16).max(1);
    let mut next = 0usize;
    let mut word = [0u8; 8];
    for (round, module) in big.iter().cycle().take(big.len().max(16)).enumerate() {
        if round < big.len() {
            image_facts(memory, module.base, digest);
        }
        for piece in heaps.iter().skip(next).take(share) {
            let mut at = piece.base;
            while at + 8 <= piece.base + piece.len {
                if !digest.read(memory, at, &mut word) {
                    break;
                }
                let hop = (u64::from(u16::from_le_bytes([word[0], word[1]]) & 0x3ff) + 1) * 8;
                at += hop;
            }
        }
        next += share;
    }
}

/// W3: listing-style jumps into code, with string and global reads.
fn w3(memory: &dyn MemoryTrait, modules: &[Module], digest: &mut Digest) {
    const IMAGE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;
    let code: Vec<Section> = modules
        .iter()
        .flat_map(|m| sections(memory, m.base))
        .filter(|s| s.characteristics & IMAGE_SCN_MEM_EXECUTE != 0 && s.len >= 256)
        .collect();
    let held = |at: u64| matches!(memory.stretch_at(at), Stretch::Held { .. });
    let mut seed = 0x2a1_f1c2u64;
    let mut next = || {
        seed = seed.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = seed;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    };
    let mut listing = [0u8; 256];
    let mut global = [0u8; 64];
    for _ in 0..200_000 {
        let section = &code[(next() % code.len() as u64) as usize];
        let at = section.start + next() % (section.len - 255);
        if !digest.read(memory, at, &mut listing) {
            continue;
        }
        let mut followed = 0;
        for offset in 0..252 {
            let value = u64::from(u32::from_le_bytes(
                listing[offset..offset + 4].try_into().unwrap(),
            ));
            if value > 0x10000 && held(value) {
                digest.read(memory, value, &mut global);
                followed += 1;
                if followed == 4 {
                    break;
                }
            }
        }
    }
}

/// Every byte of every piece read through `memory`, folded.
fn scan(memory: &dyn MemoryTrait, pieces: &[Piece], digest: &mut Digest) -> u64 {
    let mut bytes = 0u64;
    let mut buffer = vec![0u8; 1 << 20];
    for piece in pieces {
        let mut at = piece.base;
        let end = piece.base + piece.len;
        while at < end {
            let len = ((end - at) as usize).min(buffer.len());
            memory
                .read(at, &mut buffer[..len])
                .expect("a piece's bytes read");
            digest.bytes(&buffer[..len]);
            bytes += len as u64;
            at += len as u64;
        }
    }
    bytes
}

fn run(
    memory: &dyn MemoryTrait,
    workload: &str,
    pieces: &[Piece],
    modules: &[Module],
    digest: &mut Digest,
) {
    match workload {
        "w1" => w1(memory, modules, digest),
        "w2" => w2(memory, pieces, modules, digest),
        "w3" => w3(memory, modules, digest),
        "scan" => {
            let total: u64 = pieces.iter().map(|p| p.len).sum();
            assert_eq!(scan(memory, pieces, digest), total, "every byte scanned");
        }
        other => panic!("RDEX_PIECES_WORKLOAD={other}: w1, w2, w3 or scan"),
    }
}

#[test]
#[ignore = "off-line: the folder is not in the repository; see the module doc"]
fn a_dumper_folder_opens_scans_and_costs_what_it_costs() {
    let folder = std::env::var("RDEX_ADENLAND_FOLDER").expect(
        "RDEX_ADENLAND_FOLDER is not set: this ignored test measures a dumper folder and has nothing to measure without one",
    );
    let backing = std::env::var("RDEX_PIECES_BACKING").unwrap_or_else(|_| "mapped".into());
    let workload = std::env::var("RDEX_PIECES_WORKLOAD").unwrap_or_else(|_| "scan".into());
    let page: u64 = std::env::var("RDEX_WINDOW_PAGE")
        .map(|v| v.parse().unwrap())
        .unwrap_or(64 << 10);
    let count: usize = std::env::var("RDEX_WINDOW_COUNT")
        .map(|v| v.parse().unwrap())
        .unwrap_or(512);
    let folder = PathBuf::from(folder);
    let (pieces, modules, cut) = pieces_of(&folder);
    let total: u64 = pieces.iter().map(|p| p.len).sum();
    // The index: the pieces' list as handed in, and its paths.
    let index_bytes = pieces.len() * std::mem::size_of::<Piece>()
        + pieces
            .iter()
            .map(|p| p.file.as_os_str().len() * 2)
            .sum::<usize>();
    let mut digest = Digest::default();
    let before = private_bytes();
    // The counters are read while the backing is still alive: its windows
    // are what is measured.
    let (after_open, took, shape, end) = if backing == "windowed" {
        let memory = Windowed::new(pieces.clone(), page, count);
        let after_open = private_bytes();
        let started = std::time::Instant::now();
        run(&memory, &workload, &pieces, &modules, &mut digest);
        let took = started.elapsed();
        let end = counters();
        let shape = format!(
            "windows of {page} bytes, {count} of them (bound {} MiB)",
            memory.windows.bound() >> 20
        );
        (after_open, took, shape, end)
    } else {
        let memory = PieceMemory::map(pieces.clone(), AddressWidth::Bits32)
            .expect("the folder's pieces map (pieces that failed to map: cap 0)");
        let after_open = private_bytes();
        let started = std::time::Instant::now();
        run(&memory, &workload, &pieces, &modules, &mut digest);
        let took = started.elapsed();
        (after_open, took, "mapped".to_string(), counters())
    };
    let after = end.private_usage;
    let growth = after.saturating_sub(before);
    eprintln!(
        "RESULT backing={backing} workload={workload} shape=[{shape}] time_ms={} growth_mib={:.1} open_mib={:.1} peak_commit_mib={:.1} index_bytes={index_bytes} digest={:#018x} reads={} failed_reads={} pieces={} modules={} cut={cut} total_bytes={total}",
        took.as_millis(),
        growth as f64 / (1 << 20) as f64,
        after_open.saturating_sub(before) as f64 / (1 << 20) as f64,
        end.peak_pagefile_usage as f64 / (1 << 20) as f64,
        digest.value,
        digest.reads,
        digest.failed,
        pieces.len(),
        modules.len(),
    );
    if backing == "mapped" && workload == "scan" {
        // R37's threshold, asserted for the mapping's full scan (the owner's
        // Q12 proposal): growth over the open and the scan at most 64 MiB
        // plus the index.
        let threshold = (64 << 20) + index_bytes;
        assert!(
            growth <= threshold,
            "the mapped backing's private bytes grew by {growth} over the open and the scan, above R37's threshold of 64 MiB plus the index ({index_bytes} bytes): {threshold}"
        );
    }
}
