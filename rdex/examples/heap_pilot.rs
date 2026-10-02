//! Task K1, step 1: the pilot. Counts only — no address, no byte.
//!
//! `cargo run -p rdex --release --example heap_pilot -- <dump.dmp>...`
//!
//! For each dump: the heaps the PEB lists (the 32-bit PEB of a WOW64 dump
//! and the 64-bit one beside it), by kind (NT heap or segment heap, by the
//! signature at the kind's offset), by front end (`FrontEndHeapType`), and
//! whether each heap's own metadata is captured: the `_HEAP`, every segment
//! on its `SegmentList`, and whether the first block header of each segment
//! decodes with the heap's `Encoding` to a header whose checksum holds.
//! Plus the identity of the dump's `ntdll` against this host's PDBs.
//!
//! On 10.0.26200 the PEB's array holds only the process heap; the full list
//! is `ntdll!RtlpProcessHeaps`. Set `RTLP_PROCESS_HEAPS_RVA_X86` to its RVA in
//! the dump's 32-bit `ntdll` (`heap_layouts <wntdll.pdb> --grep
//! RtlpProcessHeaps`) and the pilot walks that list too. The `ntdll` it uses
//! is the one whose debug id is this host's `wntdll.pdb`
//! (`AB913EB2...`): the pilot was written for two dumps of that build, and
//! the walker proper (`rdex::dump_heap`) does not depend on a PDB.

use minidump::Module;
use rdex::MinidumpLoader;
use rdex::minidump_memory::MinidumpMemory;
use remu64::memory::MemoryTrait;

#[derive(Default, Debug)]
struct Tally {
    heaps_listed: u32,
    heap_pointer_unreadable: u32,
    heap_taken_from_process_heap: u32,
    heap_struct_absent: u32,
    nt_heap: u32,
    segment_heap: u32,
    unknown_signature: u32,
    front_end_none: u32,
    front_end_lfh: u32,
    front_end_other: u32,
    lfh_front_end_captured: u32,
    encoded_heaps: u32,
    segments: u32,
    segments_captured: u32,
    first_entry_checksum_ok: u32,
    first_entry_checksum_bad: u32,
    first_entry_absent: u32,
    virtual_blocks_lists: u32,
    list_broken: u32,
}

struct Arch {
    ptr: u64,
    peb_heap_count: u64,
    peb_heaps: u64,
    heap_signature: u64,
    segment_signature: u64,
    segment_list: u64,
    segment_list_entry: u64,
    first_entry: u64,
    encode_flag_mask: u64,
    encoding: u64,
    entry_code: u64,
    front_end_heap: u64,
    front_end_type: u64,
    virtual_allocd: u64,
    segment_heap_signature: u64,
}

const X86: Arch = Arch {
    ptr: 4,
    peb_heap_count: 0x88,
    peb_heaps: 0x90,
    heap_signature: 0x60,
    segment_signature: 0x08,
    segment_list: 0xa4,
    segment_list_entry: 0x10,
    first_entry: 0x24,
    encode_flag_mask: 0x4c,
    encoding: 0x50,
    entry_code: 0,
    front_end_heap: 0xe4,
    front_end_type: 0xea,
    virtual_allocd: 0x9c,
    segment_heap_signature: 0x08,
};

const X64: Arch = Arch {
    ptr: 8,
    peb_heap_count: 0xe8,
    peb_heaps: 0xf0,
    heap_signature: 0x98,
    segment_signature: 0x10,
    segment_list: 0x120,
    segment_list_entry: 0x18,
    first_entry: 0x40,
    encode_flag_mask: 0x7c,
    encoding: 0x80,
    entry_code: 8,
    front_end_heap: 0x198,
    front_end_type: 0x1a2,
    virtual_allocd: 0x110,
    segment_heap_signature: 0x10,
};

fn ptr(m: &MinidumpMemory, a: &Arch, at: u64) -> Option<u64> {
    if a.ptr == 8 {
        m.read_u64(at).ok()
    } else {
        m.read_u32(at).ok().map(u64::from)
    }
}

fn captured(m: &MinidumpMemory, at: u64, len: usize) -> bool {
    let mut buf = vec![0u8; len];
    m.read(at, &mut buf).is_ok()
}

/// The heaps `PEB.ProcessHeaps` lists (with `PEB.ProcessHeap` standing in
/// for entry 0 when the array is not captured).
fn heaps_from_peb(m: &MinidumpMemory, a: &Arch, peb: u64, t: &mut Tally) -> Vec<u64> {
    let mut out = Vec::new();
    let Ok(count) = m.read_u32(peb + a.peb_heap_count) else {
        t.heap_pointer_unreadable += 1;
        return out;
    };
    let array = ptr(m, a, peb + a.peb_heaps).unwrap_or(0);
    for i in 0..u64::from(count.min(1024)) {
        t.heaps_listed += 1;
        match ptr(m, a, array + i * a.ptr) {
            Some(h) => out.push(h),
            None => {
                t.heap_pointer_unreadable += 1;
                let process_heap = if a.ptr == 8 { 0x30 } else { 0x18 };
                if let (0, Some(h)) = (i, ptr(m, a, peb + process_heap))
                    && h != 0
                {
                    t.heap_taken_from_process_heap += 1;
                    out.push(h);
                }
            }
        }
    }
    out
}

/// The heaps on `ntdll!RtlpProcessHeaps`, a list of
/// `_RTLP_PROCESS_HEAP_DESCRIPTOR` (`DescriptorLink`, then `Heap`).
fn heaps_from_descriptor_list(m: &MinidumpMemory, a: &Arch, head: u64, t: &mut Tally) -> Vec<u64> {
    let mut out = Vec::new();
    let mut link = ptr(m, a, head);
    let mut hops = 0;
    while let Some(l) = link {
        if l == head || l == 0 || hops > 4096 {
            break;
        }
        hops += 1;
        t.heaps_listed += 1;
        match ptr(m, a, l + 2 * a.ptr) {
            Some(h) => out.push(h),
            None => t.heap_pointer_unreadable += 1,
        }
        link = ptr(m, a, l);
    }
    if link.is_none() {
        t.list_broken += 1;
    }
    out
}

fn census(m: &MinidumpMemory, a: &Arch, heaps: &[u64], t: &mut Tally) {
    for &heap in heaps {
        if !captured(m, heap, 0x100) {
            t.heap_struct_absent += 1;
            continue;
        }
        let nt = m.read_u32(heap + a.heap_signature).ok() == Some(0xEEFF_EEFF);
        let seg = m.read_u32(heap + a.segment_heap_signature).ok() == Some(0xDDEE_DDEE);
        if seg {
            t.segment_heap += 1;
            continue;
        }
        if !nt {
            t.unknown_signature += 1;
            continue;
        }
        t.nt_heap += 1;
        match m.read_u8(heap + a.front_end_type).unwrap_or(0xff) {
            0 => t.front_end_none += 1,
            2 => {
                t.front_end_lfh += 1;
                if let Some(fe) = ptr(m, a, heap + a.front_end_heap)
                    && fe != 0
                    && captured(m, fe, 0x100)
                {
                    t.lfh_front_end_captured += 1;
                }
            }
            _ => t.front_end_other += 1,
        }
        let mask = m.read_u32(heap + a.encode_flag_mask).unwrap_or(0);
        let encoded = mask & 0x0010_0000 != 0;
        if encoded {
            t.encoded_heaps += 1;
        }
        let mut code = [0u8; 8];
        let _ = m.read(heap + a.encoding + a.entry_code, &mut code);
        let va = heap + a.virtual_allocd;
        if captured(m, va, (a.ptr * 2) as usize) {
            t.virtual_blocks_lists += 1;
        }
        // SegmentList: a LIST_ENTRY whose links point at each segment's
        // SegmentListEntry.
        let head = heap + a.segment_list;
        let mut link = ptr(m, a, head);
        let mut hops = 0;
        while let Some(l) = link {
            if l == head || l == 0 || hops > 4096 {
                break;
            }
            hops += 1;
            t.segments += 1;
            let segment = l - a.segment_list_entry;
            if m.read_u32(segment + a.segment_signature).ok() == Some(0xFFEE_FFEE) {
                t.segments_captured += 1;
                if let Some(first) = ptr(m, a, segment + a.first_entry) {
                    let mut raw = [0u8; 8];
                    if m.read(first + a.entry_code, &mut raw).is_ok() {
                        if encoded {
                            for k in 0..8 {
                                raw[k] ^= code[k];
                            }
                        }
                        if raw[0] ^ raw[1] ^ raw[2] == raw[3] {
                            t.first_entry_checksum_ok += 1;
                        } else {
                            t.first_entry_checksum_bad += 1;
                        }
                    } else {
                        t.first_entry_absent += 1;
                    }
                }
            }
            link = ptr(m, a, l);
        }
    }
}

fn main() {
    for path in std::env::args().skip(1) {
        let started = std::time::Instant::now();
        let loader = match MinidumpLoader::load(&path) {
            Ok(l) => l,
            Err(e) => {
                println!("{path}: refused: {e}");
                continue;
            }
        };
        let name = std::path::Path::new(&path)
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        println!("== {name}");
        println!("  wow64 view: {:?}", loader.wow64_view());
        // `RTLP_PROCESS_HEAPS_RVA_X86`: the RVA of `ntdll!RtlpProcessHeaps`
        // in the dump's 32-bit ntdll (from its PDB, `heap_layouts --grep`).
        let list_rva: Option<u64> = std::env::var("RTLP_PROCESS_HEAPS_RVA_X86")
            .ok()
            .and_then(|v| u64::from_str_radix(v.trim_start_matches("0x"), 16).ok());
        let mut ntdll32: Option<u64> = None;
        for module in loader.get_modules() {
            let file = module.code_file();
            let lower = file.to_ascii_lowercase();
            if lower.ends_with("\\ntdll.dll") {
                let id = module
                    .debug_identifier()
                    .map(|d| d.breakpad().to_string())
                    .unwrap_or_default();
                if id == "AB913EB299DA20C88774FA999509732A1" {
                    ntdll32 = Some(module.base_address());
                }
                println!(
                    "  ntdll ({}): debug id {id}",
                    if lower.contains("syswow64") {
                        "SysWOW64"
                    } else {
                        "System32"
                    },
                );
            }
        }
        let memory = MinidumpMemory::new(loader.get_dump());
        println!("  captured regions: {}", memory.region_count());
        // The thread list's TEB is the 32-bit TEB for one writer and the
        // 64-bit TEB for another; each TEB names itself (NtTib.Self at +0x18
        // in a TEB32, +0x30 in a TEB64), and in a WOW64 thread the TEB32
        // sits 0x2000 above the TEB64.
        let teb = loader.get_teb_address().unwrap_or(0);
        let is32 = |t: u64| memory.read_u32(t + 0x18).ok().map(u64::from) == Some(t);
        let is64 = |t: u64| memory.read_u64(t + 0x30).ok() == Some(t);
        let (teb32, teb64) = if is32(teb) {
            (
                Some(teb),
                Some(teb.wrapping_sub(0x2000)).filter(|&t| is64(t)),
            )
        } else if is64(teb) {
            (Some(teb + 0x2000).filter(|&t| is32(t)), Some(teb))
        } else {
            (None, None)
        };
        println!(
            "  thread-list TEB kind: {}; TEB32 found {}, TEB64 found {}",
            if is32(teb) {
                "32-bit"
            } else if is64(teb) {
                "64-bit"
            } else {
                "neither"
            },
            teb32.is_some(),
            teb64.is_some()
        );
        if let Some(t) = teb32
            && let Ok(peb32) = memory.read_u32(t + 0x30)
        {
            let peb32 = u64::from(peb32);
            let mut t32 = Tally::default();
            let heaps = heaps_from_peb(&memory, &X86, peb32, &mut t32);
            census(&memory, &X86, &heaps, &mut t32);
            let ph = memory.read_u32(peb32 + 0x18).unwrap_or(0);
            println!(
                "  32-bit PEB.ProcessHeaps: process heap pointer nonzero {}; {t32:?}",
                ph != 0
            );
            if let (Some(base), Some(rva)) = (ntdll32, list_rva) {
                let mut tl = Tally::default();
                let heaps = heaps_from_descriptor_list(&memory, &X86, base + rva, &mut tl);
                census(&memory, &X86, &heaps, &mut tl);
                println!("  32-bit ntdll!RtlpProcessHeaps: {tl:?}");
            }
        }
        if let Some(t) = teb64
            && let Ok(peb64) = memory.read_u64(t + 0x60)
        {
            let mut t64 = Tally::default();
            let heaps = heaps_from_peb(&memory, &X64, peb64, &mut t64);
            census(&memory, &X64, &heaps, &mut t64);
            let ph = memory.read_u64(peb64 + 0x30).unwrap_or(0);
            let ph_nt = ph != 0 && memory.read_u32(ph + 0x98).ok() == Some(0xEEFF_EEFF);
            let ph_seg = ph != 0 && memory.read_u32(ph + 0x10).ok() == Some(0xDDEE_DDEE);
            println!(
                "  64-bit PEB: ProcessHeaps array captured {}; process heap captured as NT heap {ph_nt}, as segment heap {ph_seg}; {t64:?}",
                ptr(&memory, &X64, peb64 + 0xf0).is_some_and(|a| captured(&memory, a, 8))
            );
        }
        // Every captured region start that carries a heap's own signature
        // and self-pointer: what a scan would find, listed or not.
        let (mut scan32, mut scan64, mut seg32, mut seg64) = (0, 0, 0, 0);
        for region in memory.regions() {
            let s = region.address;
            let d = region.data;
            let u32_at = |o: usize| {
                d.get(o..o + 4)
                    .map(|b| u32::from_le_bytes(b.try_into().unwrap()))
            };
            let u64_at = |o: usize| {
                d.get(o..o + 8)
                    .map(|b| u64::from_le_bytes(b.try_into().unwrap()))
            };
            if u32_at(0x60) == Some(0xEEFF_EEFF) && u32_at(0x18).map(u64::from) == Some(s) {
                scan32 += 1;
            }
            if u32_at(0x98) == Some(0xEEFF_EEFF) && u64_at(0x28) == Some(s) {
                scan64 += 1;
            }
            if u32_at(0x08) == Some(0xDDEE_DDEE) {
                seg32 += 1;
            }
            if u32_at(0x10) == Some(0xDDEE_DDEE) {
                seg64 += 1;
            }
        }
        println!(
            "  scan of region starts: NT heap x86 {scan32}, NT heap x64 {scan64}, segment heap x86 {seg32}, x64 {seg64}"
        );
        println!("  pilot time: {:?}", started.elapsed());
    }
}
