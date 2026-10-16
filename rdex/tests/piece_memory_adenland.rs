//! R37's own checks of `PieceMemory`, and the unsafe rule's measured-win
//! clause, over a dumper's folder (task ARCH-AUDIT-2a1; off-line, the folder
//! is not in the repository).
//!
//! The pieces are built from the folder's file names — `region_<BASE16>_<SIZE8>_<PROT>.bin`
//! — and its module files, each at the `ImageBase` its own header holds (a v1
//! folder rewrites it to the load base). A test helper, not task 2a2's
//! parser: a module file that runs into the next piece is cut there, and
//! counted. Then, in one process per run:
//!
//! * `RDEX_PIECES_BACKING=mapped`: `PieceMemory::map`, every byte scanned;
//! * `RDEX_PIECES_BACKING=windowed`: the best safe alternative (fix round 1,
//!   review B I7): a bounded cache of 1 MiB windows, 64 of them at most,
//!   each read by a positioned read and evicted least-recently-used, every
//!   read answered by a copy out of a window. `find_region` lends nothing
//!   (an evicted window cannot keep a borrowed slice alive), which
//!   `MemoryTrait` allows: every caller falls back to `read`;
//! * `RDEX_PIECES_BACKING=safe`: the same pieces through a safe backing that
//!   reads each piece into this process's memory on its first touch and
//!   keeps it (the shape of `PieceMemory`'s own fallback);
//!
//! and the process's private bytes (`PROCESS_MEMORY_COUNTERS_EX.PrivateUsage`)
//! are printed before the map, after it and after the scan, with the scan's
//! time. For the mapped backing R37's threshold is **asserted**, not printed:
//! private bytes grow by at most 64 MiB plus the index (the pieces' list)
//! over the open and the scan.
//!
//! `RDEX_ADENLAND_FOLDER=<dir> RDEX_PIECES_BACKING=mapped cargo test --release
//! -p rdex --test piece_memory_adenland -- --ignored --nocapture`, then
//! `windowed` and `safe`, interleaved, each its own process. Under
//! `--ignored` a missing `RDEX_ADENLAND_FOLDER` is a failure, not a pass.

#![cfg(windows)]

use std::path::{Path, PathBuf};
use std::sync::OnceLock;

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

fn private_bytes() -> usize {
    let mut counters = Counters {
        cb: std::mem::size_of::<Counters>() as u32,
        ..Counters::default()
    };
    // SAFETY: this process's pseudo-handle and a counters struct of the size given.
    let ok = unsafe { K32GetProcessMemoryInfo(GetCurrentProcess(), &mut counters, counters.cb) };
    assert!(ok != 0, "K32GetProcessMemoryInfo");
    counters.private_usage
}

/// The folder's pieces, and how many module files were cut at the next piece.
fn pieces_of(folder: &Path) -> (Vec<Piece>, usize) {
    let mut pieces = Vec::new();
    for entry in std::fs::read_dir(folder).expect("the folder") {
        let path = entry.unwrap().path();
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        if let Some(rest) = name.strip_prefix("region_") {
            let mut parts = rest.split('_');
            let base = u64::from_str_radix(parts.next().unwrap(), 16).unwrap();
            let size = u64::from_str_radix(parts.next().unwrap(), 16).unwrap();
            pieces.push(Piece::new(base, size, &path, 0, Permission::READ));
        } else if name.ends_with(".json") {
            continue;
        } else {
            let bytes = std::fs::read(&path).unwrap();
            let Some(e_lfanew) = bytes
                .get(0x3c..0x40)
                .map(|b| u32::from_le_bytes(b.try_into().unwrap()) as usize)
            else {
                continue;
            };
            let base = match bytes.get(e_lfanew + 24..e_lfanew + 26) {
                Some([0x0b, 0x01]) => u64::from(u32::from_le_bytes(
                    bytes[e_lfanew + 52..e_lfanew + 56].try_into().unwrap(),
                )),
                Some([0x0b, 0x02]) => {
                    u64::from_le_bytes(bytes[e_lfanew + 48..e_lfanew + 56].try_into().unwrap())
                }
                _ => continue,
            };
            pieces.push(Piece::new(
                base,
                bytes.len() as u64,
                &path,
                0,
                Permission::READ,
            ));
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
    (pieces, cut)
}

/// The safe backing: each piece read whole on its first touch and kept.
struct ReadAndKeep {
    pieces: Vec<Piece>,
    cells: Vec<OnceLock<Vec<u8>>>,
}

impl ReadAndKeep {
    fn bytes(&self, index: usize) -> &[u8] {
        self.cells[index].get_or_init(|| {
            let piece = &self.pieces[index];
            let all = std::fs::read(&piece.file).unwrap();
            all[piece.offset as usize..(piece.offset + piece.len) as usize].to_vec()
        })
    }
}

impl MemoryTrait for ReadAndKeep {
    fn find_region(&self, addr: u64) -> Option<MemoryRegionRef<'_>> {
        let index = self
            .pieces
            .partition_point(|p| p.base <= addr)
            .checked_sub(1)?;
        let piece = &self.pieces[index];
        if addr >= piece.base + piece.len {
            return None;
        }
        Some(MemoryRegionRef {
            address: addr,
            data: &self.bytes(index)[(addr - piece.base) as usize..],
            permissions: Permission::READ,
        })
    }
    fn find_region_mut(&mut self, _addr: u64) -> Option<MemoryRegionMut<'_>> {
        None
    }
    fn permissions(&self, _addr: u64) -> remu64::Result<Permission> {
        Ok(Permission::READ)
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

/// The best safe alternative to the mapping: a bounded least-recently-used
/// cache of 1 MiB windows, every read a copy out of one.
struct Windowed {
    pieces: Vec<Piece>,
    files: std::sync::Mutex<std::collections::HashMap<PathBuf, std::fs::File>>,
    cache: std::sync::Mutex<WindowCache>,
}

#[derive(Default)]
struct WindowCache {
    windows: std::collections::HashMap<(usize, u64), std::sync::Arc<Vec<u8>>>,
    order: std::collections::VecDeque<(usize, u64)>,
}

const WINDOW: u64 = 1 << 20;
const WINDOWS: usize = 64;

impl Windowed {
    fn new(pieces: Vec<Piece>) -> Self {
        Windowed {
            pieces,
            files: Default::default(),
            cache: Default::default(),
        }
    }

    /// Window `window` of piece `index`, from the cache or read now.
    fn window(&self, index: usize, window: u64) -> std::sync::Arc<Vec<u8>> {
        let key = (index, window);
        let mut cache = self.cache.lock().unwrap();
        if let Some(bytes) = cache.windows.get(&key).cloned() {
            cache.order.retain(|k| *k != key);
            cache.order.push_back(key);
            return bytes;
        }
        let piece = &self.pieces[index];
        let from = window * WINDOW;
        let len = (piece.len - from).min(WINDOW) as usize;
        let mut bytes = vec![0u8; len];
        {
            let mut files = self.files.lock().unwrap();
            let file = files
                .entry(piece.file.clone())
                .or_insert_with(|| std::fs::File::open(&piece.file).unwrap());
            let mut filled = 0;
            while filled < len {
                let n = std::os::windows::fs::FileExt::seek_read(
                    file,
                    &mut bytes[filled..],
                    piece.offset + from + filled as u64,
                )
                .unwrap();
                assert!(n != 0, "{} ends early", piece.file.display());
                filled += n;
            }
        }
        let bytes = std::sync::Arc::new(bytes);
        cache.windows.insert(key, bytes.clone());
        cache.order.push_back(key);
        while cache.order.len() > WINDOWS {
            let old = cache.order.pop_front().unwrap();
            cache.windows.remove(&old);
        }
        bytes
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
    /// Lends nothing: a window may be evicted while the slice is borrowed.
    /// `MemoryTrait` lets a backing answer `None` here; callers read.
    fn find_region(&self, _addr: u64) -> Option<MemoryRegionRef<'_>> {
        None
    }
    fn read(&self, addr: u64, buf: &mut [u8]) -> remu64::Result<()> {
        let mut done = 0usize;
        while done < buf.len() {
            let at = addr + done as u64;
            let index = self
                .piece_at(at)
                .ok_or(remu64::EmulatorError::UnmappedMemory {
                    address: at,
                    size: buf.len() - done,
                    kind: remu64::AccessKind::Read,
                })?;
            let in_piece = at - self.pieces[index].base;
            let window = self.window(index, in_piece / WINDOW);
            let from = (in_piece % WINDOW) as usize;
            let n = (window.len() - from).min(buf.len() - done);
            buf[done..done + n].copy_from_slice(&window[from..from + n]);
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
            .map(|_| Permission::READ)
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

/// Every byte of every piece read through `memory`, folded into a checksum.
fn scan(memory: &dyn MemoryTrait, pieces: &[Piece]) -> (u64, u64) {
    let mut sum = 0u64;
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
            for &byte in &buffer[..len] {
                sum = sum.wrapping_mul(31).wrapping_add(u64::from(byte));
            }
            bytes += len as u64;
            at += len as u64;
        }
    }
    (bytes, sum)
}

#[test]
#[ignore = "off-line: the folder is not in the repository; see the module doc"]
fn a_dumper_folder_opens_scans_and_costs_what_it_costs() {
    let folder = std::env::var("RDEX_ADENLAND_FOLDER").expect(
        "RDEX_ADENLAND_FOLDER is not set: this ignored test measures a dumper folder and has nothing to measure without one",
    );
    let backing = std::env::var("RDEX_PIECES_BACKING").unwrap_or_else(|_| "mapped".into());
    let folder = PathBuf::from(folder);
    let (pieces, cut) = pieces_of(&folder);
    let total: u64 = pieces.iter().map(|p| p.len).sum();
    // The index: the pieces' list as handed in, and its paths.
    let index_bytes = pieces.len() * std::mem::size_of::<Piece>()
        + pieces
            .iter()
            .map(|p| p.file.as_os_str().len() * 2)
            .sum::<usize>();
    let before = private_bytes();
    let started = std::time::Instant::now();
    let (bytes, sum, after_map, stretches, after_scan) = if backing == "safe" {
        let memory = ReadAndKeep {
            cells: (0..pieces.len()).map(|_| OnceLock::new()).collect(),
            pieces: pieces.clone(),
        };
        let after_map = private_bytes();
        let (bytes, sum) = scan(&memory, &pieces);
        (bytes, sum, after_map, None, private_bytes())
    } else if backing == "windowed" {
        let memory = Windowed::new(pieces.clone());
        let after_map = private_bytes();
        let (bytes, sum) = scan(&memory, &pieces);
        (bytes, sum, after_map, None, private_bytes())
    } else {
        let memory = PieceMemory::map(pieces.clone(), AddressWidth::Bits32)
            .expect("the folder's pieces map (pieces that failed to map: cap 0)");
        let after_map = private_bytes();
        let mut held = 0u64;
        let mut at = 0u64;
        while at < 1 << 32 {
            match memory.stretch_at(at) {
                Stretch::Held { end } => {
                    held += end - at;
                    at = end;
                }
                Stretch::Absent { end } => at = end,
                _ => break,
            }
        }
        let (bytes, sum) = scan(&memory, &pieces);
        (bytes, sum, after_map, Some(held), private_bytes())
    };
    eprintln!(
        "pieces: backing {backing}; {} pieces ({cut} module files cut at the next piece), {total} bytes; stretches held {stretches:?}; scanned {bytes} bytes (checksum {sum:#x}) in {:?}; private bytes: before {before}, after open {after_map}, after scan {after_scan}; growth over the scan {} MiB, over open and scan {} MiB; index {index_bytes} bytes",
        pieces.len(),
        started.elapsed(),
        (after_scan as i64 - after_map as i64) / (1 << 20),
        (after_scan as i64 - before as i64) / (1 << 20),
    );
    assert_eq!(bytes, total, "every piece's bytes were scanned");
    if let Some(held) = stretches {
        assert_eq!(held, total, "the stretches' total is the pieces' sum");
        // R37's threshold, asserted for the mapping (the owner's Q12
        // proposal): growth over the open and the scan at most 64 MiB plus
        // the index.
        let growth = after_scan.saturating_sub(before);
        let threshold = (64 << 20) + index_bytes;
        assert!(
            growth <= threshold,
            "the mapped backing's private bytes grew by {growth} over the open and the scan, above R37's threshold of 64 MiB plus the index ({index_bytes} bytes): {threshold}"
        );
    }
}
