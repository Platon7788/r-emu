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
//! * `RDEX_PIECES_BACKING=safe`: the same pieces through a safe backing that
//!   reads each piece into this process's memory on its first touch and
//!   keeps it (the non-Windows fallback's shape, and what a windowed reader
//!   that keeps its windows costs);
//!
//! and the process's private bytes (`PROCESS_MEMORY_COUNTERS_EX.PrivateUsage`)
//! are printed before the map, after it and after the scan.
//!
//! `RDEX_ADENLAND_FOLDER=<dir> RDEX_PIECES_BACKING=mapped cargo test --release
//! -p rdex --test piece_memory_adenland -- --ignored --nocapture`, then
//! `safe`, interleaved.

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
    let Ok(folder) = std::env::var("RDEX_ADENLAND_FOLDER") else {
        eprintln!("RDEX_ADENLAND_FOLDER is not set");
        return;
    };
    let backing = std::env::var("RDEX_PIECES_BACKING").unwrap_or_else(|_| "mapped".into());
    let folder = PathBuf::from(folder);
    let (pieces, cut) = pieces_of(&folder);
    let total: u64 = pieces.iter().map(|p| p.len).sum();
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
        "pieces: backing {backing}; {} pieces ({cut} module files cut at the next piece), {total} bytes; stretches held {stretches:?}; scanned {bytes} bytes (checksum {sum:#x}) in {:?}; private bytes: before {before}, after open {after_map}, after scan {after_scan}; growth over the scan {} MiB, over open and scan {} MiB",
        pieces.len(),
        started.elapsed(),
        (after_scan as i64 - after_map as i64) / (1 << 20),
        (after_scan as i64 - before as i64) / (1 << 20),
    );
    assert_eq!(bytes, total, "every piece's bytes were scanned");
    if let Some(held) = stretches {
        assert_eq!(held, total, "the stretches' total is the pieces' sum");
    }
}
