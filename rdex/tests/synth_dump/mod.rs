//! A minidump written byte by byte from a description (task ARCH-AUDIT-2a1):
//! a system-info stream, a module list, a `Memory64ListStream`, and when
//! asked a memory-info list and a thread list. Deterministic: the same
//! description gives the same file, so what a reader answers over it can be
//! recorded and compared across commits.
//!
//! Like `dump_fixture/`, it is a `mod synth_dump;` in each test that uses it.
//! It calls no writer API: it is the test's own bytes, the way
//! `captured_regions_test.rs` writes its memory lists.

#![allow(dead_code)]

use std::path::{Path, PathBuf};

pub const MINIDUMP_SIGNATURE: u32 = 0x504d_444d;
pub const MINIDUMP_VERSION: u32 = 42899;
pub const THREAD_LIST_STREAM: u32 = 3;
pub const MODULE_LIST_STREAM: u32 = 4;
pub const SYSTEM_INFO_STREAM: u32 = 7;
pub const MEMORY_INFO_LIST_STREAM: u32 = 16;
pub const MEMORY64_LIST_STREAM: u32 = 9;
pub const ARCH_AMD64: u16 = 9;
pub const ARCH_X86: u16 = 0;

pub const MEM_COMMIT: u32 = 0x1000;
pub const MEM_RESERVE: u32 = 0x2000;
pub const MEM_FREE: u32 = 0x1_0000;
pub const MEM_PRIVATE: u32 = 0x2_0000;
pub const MEM_MAPPED: u32 = 0x4_0000;
pub const MEM_IMAGE: u32 = 0x100_0000;

/// One module list entry.
#[derive(Debug, Clone)]
pub struct Module {
    pub path: String,
    pub base: u64,
    pub size_of_image: u32,
    pub time_date_stamp: u32,
    /// `RSDS` GUID (file byte order) and age.
    pub rsds: Option<([u8; 16], u32)>,
}

/// One memory-info row.
#[derive(Debug, Clone, Copy)]
pub struct Info {
    pub base: u64,
    pub allocation_base: u64,
    pub allocation_protect: u32,
    pub size: u64,
    pub state: u32,
    pub protect: u32,
    pub kind: u32,
}

/// One thread: its id, TEB, the stack range the list names (`stack_base`
/// and its captured bytes are expected among the memory descriptors, or
/// not, as the description says), and its raw `CONTEXT` bytes.
#[derive(Debug, Clone)]
pub struct Thread {
    pub id: u32,
    pub teb: u64,
    pub stack_start: u64,
    pub stack_len: u32,
    pub context: Vec<u8>,
}

/// What the dump holds.
#[derive(Debug, Clone, Default)]
pub struct Dump {
    /// `true` for an x86 dump, else AMD64.
    pub x86: bool,
    pub modules: Vec<Module>,
    /// Captured memory: `(base, bytes)`, in list order.
    pub memory: Vec<(u64, Vec<u8>)>,
    /// `None`: no memory-info stream.
    pub info: Option<Vec<Info>>,
    /// `None`: no thread list.
    pub threads: Option<Vec<Thread>>,
}

fn u16le(out: &mut Vec<u8>, v: u16) {
    out.extend_from_slice(&v.to_le_bytes());
}
fn u32le(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_le_bytes());
}
fn u64le(out: &mut Vec<u8>, v: u64) {
    out.extend_from_slice(&v.to_le_bytes());
}

impl Dump {
    /// The file's bytes.
    pub fn bytes(&self) -> Vec<u8> {
        let streams = 3 + u32::from(self.info.is_some()) + u32::from(self.threads.is_some());
        let directory = 32u32;
        let mut out = Vec::new();
        u32le(&mut out, MINIDUMP_SIGNATURE);
        u32le(&mut out, MINIDUMP_VERSION);
        u32le(&mut out, streams);
        u32le(&mut out, directory);
        u32le(&mut out, 0);
        u32le(&mut out, 0);
        u64le(&mut out, 0);
        out.resize(out.len() + 12 * streams as usize, 0);
        let mut entries: Vec<(u32, u32, u32)> = Vec::new();

        // SystemInfoStream, 56 bytes.
        let rva = out.len() as u32;
        u16le(&mut out, if self.x86 { ARCH_X86 } else { ARCH_AMD64 });
        u16le(&mut out, 6);
        u16le(&mut out, 0);
        out.extend_from_slice(&[8, 1]);
        u32le(&mut out, 10);
        u32le(&mut out, 0);
        u32le(&mut out, 22631);
        u32le(&mut out, 2);
        u32le(&mut out, 0);
        u16le(&mut out, 0);
        u16le(&mut out, 0);
        out.extend_from_slice(&[0; 24]);
        entries.push((SYSTEM_INFO_STREAM, out.len() as u32 - rva, rva));

        // Module names and CodeView records, then the list.
        let mut names = Vec::new();
        let mut records = Vec::new();
        for module in &self.modules {
            names.push(out.len() as u32);
            let wide: Vec<u16> = module.path.encode_utf16().collect();
            u32le(&mut out, (wide.len() * 2) as u32);
            for unit in wide {
                u16le(&mut out, unit);
            }
            u16le(&mut out, 0);
            records.push(module.rsds.map(|(guid, age)| {
                let rva = out.len() as u32;
                out.extend_from_slice(b"RSDS");
                out.extend_from_slice(&guid);
                u32le(&mut out, age);
                out.extend_from_slice(b"x.pdb\0");
                (out.len() as u32 - rva, rva)
            }));
        }
        let list = out.len() as u32;
        u32le(&mut out, self.modules.len() as u32);
        for (index, module) in self.modules.iter().enumerate() {
            u64le(&mut out, module.base);
            u32le(&mut out, module.size_of_image);
            u32le(&mut out, 0);
            u32le(&mut out, module.time_date_stamp);
            u32le(&mut out, names[index]);
            out.extend_from_slice(&[0; 52]);
            let (cv_size, cv_rva) = records[index].unwrap_or((0, 0));
            u32le(&mut out, cv_size);
            u32le(&mut out, cv_rva);
            u64le(&mut out, 0);
            u64le(&mut out, 0);
            u64le(&mut out, 0);
        }
        entries.push((MODULE_LIST_STREAM, out.len() as u32 - list, list));

        // Thread contexts first (the list names their RVAs).
        let mut contexts = Vec::new();
        if let Some(threads) = &self.threads {
            for thread in threads {
                while out.len() % 16 != 0 {
                    out.push(0);
                }
                contexts.push((thread.context.len() as u32, out.len() as u32));
                out.extend_from_slice(&thread.context);
            }
        }

        // Memory64ListStream: count, base RVA, (base, size) each, then the
        // bytes in list order.
        let rva = out.len() as u32;
        let count = self.memory.len() as u64;
        let data_rva = u64::from(rva) + 16 + 16 * count;
        u64le(&mut out, count);
        u64le(&mut out, data_rva);
        let mut at = data_rva;
        let mut placed = Vec::new();
        for (base, bytes) in &self.memory {
            u64le(&mut out, *base);
            u64le(&mut out, bytes.len() as u64);
            placed.push((*base, bytes.len() as u64, at));
            at += bytes.len() as u64;
        }
        entries.push((MEMORY64_LIST_STREAM, out.len() as u32 - rva, rva));
        for (_, bytes) in &self.memory {
            out.extend_from_slice(bytes);
        }

        if let Some(info) = &self.info {
            let rva = out.len() as u32;
            u32le(&mut out, 16);
            u32le(&mut out, 48);
            u64le(&mut out, info.len() as u64);
            for row in info {
                u64le(&mut out, row.base);
                u64le(&mut out, row.allocation_base);
                u32le(&mut out, row.allocation_protect);
                u32le(&mut out, 0);
                u64le(&mut out, row.size);
                u32le(&mut out, row.state);
                u32le(&mut out, row.protect);
                u32le(&mut out, row.kind);
                u32le(&mut out, 0);
            }
            entries.push((MEMORY_INFO_LIST_STREAM, out.len() as u32 - rva, rva));
        }

        if let Some(threads) = &self.threads {
            let rva = out.len() as u32;
            u32le(&mut out, threads.len() as u32);
            for (index, thread) in threads.iter().enumerate() {
                u32le(&mut out, thread.id);
                u32le(&mut out, 0);
                u32le(&mut out, 0);
                u32le(&mut out, 0);
                u64le(&mut out, thread.teb);
                // The stack descriptor names the captured bytes of the
                // stack's range when a memory descriptor holds it.
                u64le(&mut out, thread.stack_start);
                let stack_rva = placed
                    .iter()
                    .find(|&&(base, len, _)| {
                        base <= thread.stack_start
                            && thread.stack_start + u64::from(thread.stack_len) <= base + len
                    })
                    .map_or(0, |&(base, _, at)| {
                        (at + (thread.stack_start - base)) as u32
                    });
                u32le(&mut out, thread.stack_len);
                u32le(&mut out, stack_rva);
                let (size, rva) = contexts[index];
                u32le(&mut out, size);
                u32le(&mut out, rva);
            }
            entries.push((THREAD_LIST_STREAM, out.len() as u32 - rva, rva));
        }

        for (i, &(kind, size, rva)) in entries.iter().enumerate() {
            let at = directory as usize + 12 * i;
            out[at..at + 4].copy_from_slice(&kind.to_le_bytes());
            out[at + 4..at + 8].copy_from_slice(&size.to_le_bytes());
            out[at + 8..at + 12].copy_from_slice(&rva.to_le_bytes());
        }
        out
    }

    /// Written to `dir/name`; the path.
    pub fn write(&self, dir: &Path, name: &str) -> PathBuf {
        let path = dir.join(name);
        std::fs::write(&path, self.bytes())
            .unwrap_or_else(|error| panic!("writing {}: {error}", path.display()));
        path
    }
}

/// A deterministic byte for `(tag, offset)`: distinct per tag, so bytes
/// served from the wrong place read back wrong.
pub fn byte_of(tag: u64, offset: u64) -> u8 {
    let mut x = tag << 40 ^ offset ^ 0x9e37_79b9_7f4a_7c15;
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    (x ^ (x >> 31)) as u8
}

/// `len` bytes of [`byte_of`] for `tag`.
pub fn pattern(tag: u64, len: usize) -> Vec<u8> {
    (0..len as u64).map(|offset| byte_of(tag, offset)).collect()
}

/// An x64 `CONTEXT` (0x4d0 bytes) with control and integer registers valid,
/// `rip` and `rsp` set.
pub fn context_x64(rip: u64, rsp: u64) -> Vec<u8> {
    let mut context = vec![0u8; 0x4d0];
    // ContextFlags: CONTEXT_AMD64 | CONTROL | INTEGER.
    context[0x30..0x34].copy_from_slice(&0x0010_0003u32.to_le_bytes());
    context[0x98..0xa0].copy_from_slice(&rsp.to_le_bytes());
    context[0xf8..0x100].copy_from_slice(&rip.to_le_bytes());
    context
}
