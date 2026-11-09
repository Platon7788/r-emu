//! The `pointer_tables` target's input and its in-loop oracle (task FUZZ).
//!
//! # The input: a structured generator, not raw bytes
//!
//! [`PdataInput`] is an x64 image described by what R13's defects were made
//! of: a `.text` of code blocks (small functions, `int3` filler, raw bytes,
//! and switch dispatches through an `Absolute64` jump table in `.rdata`),
//! and a `.pdata` table of entries the fuzzer places anywhere in it — each
//! with its own `UNWIND_INFO`, or chained to another entry
//! (`UNW_FLAG_CHAININFO`), or a `RUNTIME_FUNCTION_INDIRECT` fragment of
//! another, or an unwind RVA of the fuzzer's choosing — so nesting, partial
//! overlap, chains, cycles and fragments of fragments are all one mutation
//! away. It also carries an optional load configuration with a Guard CF
//! function table (the declared count is the fuzzer's), caller function
//! ranges for the door that takes them, and the ask at which the
//! cancellation probe says "cancel".
//!
//! The byte format is decoded through `arbitrary`'s `Unstructured` by the
//! hand-written [`Arbitrary`] impl, and [`PdataInput::to_bytes`] is its
//! inverse, so a seed is written as the shape it is (R13's fuzz shape, its
//! reviews' shapes (a)–(f)), not searched for.
//!
//! # The oracle ([`check`])
//!
//! The doors R13 held to its bound, each run once where two were the same
//! scan (fix round 1, review I3): `pointer_tables_with_diagnostics` with no
//! functions; the `.pdata` functions through `pointer_tables_from_parsed_with`
//! with a probe that never cancels (one scan for the door and R8's ask
//! count); the caller's ranges when there are any;
//! `pointer_tables_from_memory_with_diagnostics` when the input asks; R8's
//! pair (the unprobed `.pdata` door to compare with, and the cancelled
//! run) when the input asks; and `jump_tables_in` on the first entry. Then:
//!
//! * no panic;
//! * **decoded bytes** (the `PE0064` summary's count) at most the image's
//!   decode budget, `min(MAX_DECODE_BYTES_PER_IMAGE, 4 × SizeOfImage)`, and
//!   at most the documented bound computed here from the file alone: every
//!   byte of the code section once per distinct unit covering it — at most
//!   one unit for the entry that holds it plus one per chained fragment
//!   (an indirect entry, or one whose `UNWIND_INFO` sets `CHAININFO`) whose
//!   range covers it — plus, on the caller door, the caller's ranges;
//! * **`PE0063` for the decode budget only when the budget truly was
//!   exceeded**: when it is named, the bytes decoded plus the longest range
//!   a unit can ask for (the code section) pass the budget;
//! * **R8's contract** on `pointer_tables_from_parsed_with`: a probe that
//!   never cancels changes nothing; a probe that says "cancel" at ask `k`
//!   of the `N` the door makes answers `Cancelled`, within 100 ms of the
//!   calling thread's CPU time after that ask; a `k` past `N` changes
//!   nothing.
//! * **memory** at most [`peak_bound`], from what the input laid out;
//! * **work** — the CPU time of the threads that did it, rayon's workers
//!   included (`work::timed`, task ORACLE-CPU) — at most [`cpu_bound`], linear in
//!   the image, the bytes the doors may decode and the entries, per scan:
//!   the net under work that grows faster than the input and allocates
//!   nothing (review M5).

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use arbitrary::{Arbitrary, Unstructured};
use rdex::PeRuntimeFunction;
use rdex::cancel::CancelProbe;
use rdex::diagnostics::Diagnostics;
use rdex::facts::MemoryTrait;
use rdex::limits::{MAX_DECODE_BYTES_PER_IMAGE, MAX_DECODE_BYTES_PER_IMAGE_BYTE};
use rdex::parsed_image::ParsedImage;
use rdex::pe_image::PeImage;
use rdex::pointer_tables::{self, PointerTableOptions, PointerTablesError, PtrTable};

use super::alloc::{Usage, measure};
use super::pe_fixture::{Fixture, PREFERRED_BASE_64, Section, build_exception_blob, write64};
use super::thread_clock;

/// Where `.text` goes.
pub const TEXT: u32 = 0x1000;
/// The most 16-byte units of `.text`: 16 KiB. R13's defects were shapes, not
/// sizes, and a 64 KiB `.text` ran the target at 14 inputs a second (release,
/// overflow checks and coverage on); 16 KiB runs it four times as fast.
pub const MAX_TEXT_UNITS: u32 = 1024;
/// The most entries a seed or a mutation can place (more is ignored): the
/// input's length bounds them long before this does.
pub const MAX_ENTRIES: usize = 8192;
/// The most blocks an input lays out (more is ignored).
pub const MAX_BLOCKS: usize = 1024;
/// The most entries a switch's jump table has: 32 (`bound % 32` + 1). The
/// jump tables are a structured, bounded part of `.rdata` (task FUZZ fix
/// round 1, review I3): with `bound` a whole byte, one 32-byte switch
/// wrote up to 2 KiB of table, and 512 of them a MiB of `.rdata` the data
/// scan read on every door.
pub const MAX_SWITCH_ENTRIES: u32 = 32;
/// The filler units a compact `.text` adds after its blocks: `text_units %
/// 16`, so a small input is a small image.
pub const COMPACT_EXTRA_UNITS: u32 = 16;
/// `UNW_FLAG_CHAININFO`, in the flags' place (`Version | Flags << 3`).
const CHAININFO_BYTE: u8 = 1 | (0x4 << 3);

/// One block of `.text`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Block {
    /// `sub rsp, 28h; mov eax, ecx; add rsp, 28h; ret` and `int3` to 16.
    Leaf,
    /// Sixteen `int3`.
    Filler,
    /// Sixteen bytes of the fuzzer's.
    Raw([u8; 16]),
    /// A dispatch, 32 bytes: `cmp ecx, bound; ja ret; lea rdx, [rip+T];
    /// jmp [rdx+rcx*8]; ret`, its `bound % 32 + 1`-entry `Absolute64` table `T`
    /// in `.rdata` naming the `ret` — but entry `bad` (modulo the entries), which names
    /// `bad_target` instead.
    Switch { bound: u8, bad: u8, bad_target: u32 },
}

/// How an entry's `UnwindInfoAddress` is written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unwind {
    /// Its own `UNWIND_INFO`, no flags.
    Own,
    /// Its own `UNWIND_INFO` with `UNW_FLAG_CHAININFO`, chained to the
    /// entry at this position (modulo the count) of the sorted table.
    ChainedTo(u16),
    /// `RUNTIME_FUNCTION_INDIRECT` naming the entry at this position.
    IndirectTo(u16),
    /// This RVA, as written.
    Raw(u32),
}

/// One `.pdata` entry: where it begins in `.text` (bytes, modulo its
/// length), how long it is, and its unwind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Entry {
    pub begin: u16,
    pub len: u16,
    pub unwind: Unwind,
}

/// A load configuration with a Guard CF function table: `count` declared
/// entries at `table_rva`, stride from `flags` (`4 + (flags >> 28)`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GuardCf {
    pub table_rva: u32,
    pub count: u32,
    pub flags: u32,
}

/// The whole input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PdataInput {
    /// With [`Self::full_text`], `.text` is `16 × (1 + text_units %
    /// MAX_TEXT_UNITS)` bytes, the blocks cycled to fill it; without it,
    /// the blocks laid out once and `text_units % COMPACT_EXTRA_UNITS`
    /// filler units after them, so the image is as large as the input
    /// describes and no larger (task FUZZ fix round 1, review I3).
    pub text_units: u16,
    /// The whole 16 KiB-at-most `.text`, the blocks cycled: R13's shapes
    /// (every entry to the end of a large section) need it. Two flag bits,
    /// as the memory door and R8's pair are (fix round 2, re-review I3): one
    /// bit set it on half of all mutated flag bytes, and the fuzzer kept
    /// them (42% of run6's corpus, 60 of its 76 slow units). Two bits
    /// leave every shape one mutation away and in the seeds, at a quarter
    /// of the rate. The alternative, capping `text_units` unless a second
    /// bit asks for the whole 16 KiB, gives the same odds but two meanings
    /// to one field, and a mutation of `text_units` alone would then move
    /// an R13 shape between sizes it was not found at.
    pub full_text: bool,
    /// Laid out in order (cycled with [`Self::full_text`]); `Leaf` when
    /// empty.
    pub blocks: Vec<Block>,
    /// Sorted by begin before they are written, unless `unsorted`.
    pub entries: Vec<Entry>,
    /// Write the entries in the order given (the reader refuses a table
    /// whose begins do not ascend).
    pub unsorted: bool,
    /// Run the memory door too (`pointer_tables_from_memory_with_diagnostics`,
    /// the module read from a mapped image rather than parsed): another
    /// whole scan, so on a quarter of the inputs (two flag bits; fix round 1).
    pub memory_door: bool,
    pub guard_cf: Option<GuardCf>,
    /// Function ranges for the caller door: `(begin, len)` in `.text`.
    pub caller_ranges: Vec<(u16, u16)>,
    /// Run R8's cancellation pair (the unprobed door the never-cancelling
    /// probe is compared with, and the run the probe cancels): two more
    /// whole scans, so on a quarter of the inputs (two flag bits; task FUZZ
    /// fix round 1).
    pub r8: bool,
    /// The ask the cancellation probe says "cancel" at (1-based, modulo
    /// the asks the door makes plus one).
    pub cancel_at: u16,
}

fn int<T: for<'a> Arbitrary<'a>>(u: &mut Unstructured<'_>) -> arbitrary::Result<T> {
    T::arbitrary(u)
}

impl<'a> Arbitrary<'a> for Block {
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        Ok(match int::<u8>(u)? % 4 {
            0 => Block::Leaf,
            1 => Block::Filler,
            2 => Block::Raw(int(u)?),
            _ => Block::Switch {
                bound: int(u)?,
                bad: int(u)?,
                bad_target: int(u)?,
            },
        })
    }
}

impl Block {
    fn write(&self, out: &mut Vec<u8>) {
        match self {
            Block::Leaf => out.push(0),
            Block::Filler => out.push(1),
            Block::Raw(bytes) => {
                out.push(2);
                out.extend_from_slice(bytes);
            }
            Block::Switch {
                bound,
                bad,
                bad_target,
            } => {
                out.push(3);
                out.push(*bound);
                out.push(*bad);
                out.extend_from_slice(&bad_target.to_le_bytes());
            }
        }
    }
}

impl<'a> Arbitrary<'a> for Entry {
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        let begin = int(u)?;
        let len = int(u)?;
        let unwind = match int::<u8>(u)? % 4 {
            0 => Unwind::Own,
            1 => Unwind::ChainedTo(int(u)?),
            2 => Unwind::IndirectTo(int(u)?),
            _ => Unwind::Raw(int(u)?),
        };
        Ok(Entry { begin, len, unwind })
    }
}

impl Entry {
    fn write(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.begin.to_le_bytes());
        out.extend_from_slice(&self.len.to_le_bytes());
        match self.unwind {
            Unwind::Own => out.push(0),
            Unwind::ChainedTo(to) => {
                out.push(1);
                out.extend_from_slice(&to.to_le_bytes());
            }
            Unwind::IndirectTo(to) => {
                out.push(2);
                out.extend_from_slice(&to.to_le_bytes());
            }
            Unwind::Raw(rva) => {
                out.push(3);
                out.extend_from_slice(&rva.to_le_bytes());
            }
        }
    }
}

/// A list as [`PdataInput`]'s format spells it: a byte whose low bit says
/// "one more", then the element.
fn list<'a, T>(
    u: &mut Unstructured<'a>,
    cap: usize,
    element: impl Fn(&mut Unstructured<'a>) -> arbitrary::Result<T>,
) -> arbitrary::Result<Vec<T>> {
    let mut out = Vec::new();
    while !u.is_empty() && int::<u8>(u)? & 1 == 1 {
        let item = element(u)?;
        if out.len() < cap {
            out.push(item);
        }
    }
    Ok(out)
}

fn write_list<T>(out: &mut Vec<u8>, items: &[T], write: impl Fn(&T, &mut Vec<u8>)) {
    for item in items {
        out.push(1);
        write(item, out);
    }
    out.push(0);
}

impl<'a> Arbitrary<'a> for PdataInput {
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        let text_units = int(u)?;
        let flags: u8 = int(u)?;
        let cancel_at = int(u)?;
        let guard_cf = if flags & 2 != 0 {
            Some(GuardCf {
                table_rva: int(u)?,
                count: int(u)?,
                flags: int(u)?,
            })
        } else {
            None
        };
        let blocks = list(u, MAX_BLOCKS, Block::arbitrary)?;
        let caller_ranges = list(u, 256, |u| Ok((int(u)?, int(u)?)))?;
        let entries = list(u, MAX_ENTRIES, Entry::arbitrary)?;
        Ok(PdataInput {
            text_units,
            full_text: flags & 0x88 == 0x88,
            blocks,
            entries,
            unsorted: flags & 1 != 0,
            memory_door: flags & 0x44 == 0x44,
            r8: flags & 0x30 == 0x30,
            guard_cf,
            caller_ranges,
            cancel_at,
        })
    }

    fn arbitrary_take_rest(mut u: Unstructured<'a>) -> arbitrary::Result<Self> {
        Self::arbitrary(&mut u)
    }
}

impl PdataInput {
    /// The bytes [`Arbitrary::arbitrary`] decodes to `self`: how a seed is
    /// written.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&self.text_units.to_le_bytes());
        out.push(
            u8::from(self.unsorted)
                | if self.guard_cf.is_some() { 2 } else { 0 }
                | if self.memory_door { 0x44 } else { 0 }
                | if self.full_text { 0x88 } else { 0 }
                | if self.r8 { 0x30 } else { 0 },
        );
        out.extend_from_slice(&self.cancel_at.to_le_bytes());
        if let Some(g) = &self.guard_cf {
            out.extend_from_slice(&g.table_rva.to_le_bytes());
            out.extend_from_slice(&g.count.to_le_bytes());
            out.extend_from_slice(&g.flags.to_le_bytes());
        }
        write_list(&mut out, &self.blocks, Block::write);
        write_list(&mut out, &self.caller_ranges, |(b, l), out| {
            out.extend_from_slice(&b.to_le_bytes());
            out.extend_from_slice(&l.to_le_bytes());
        });
        write_list(&mut out, &self.entries, Entry::write);
        out
    }

    /// The input decoded from `bytes` as libFuzzer hands them to the
    /// target (`arbitrary_take_rest`); `None` where the fuzzer would skip
    /// them.
    pub fn from_bytes(bytes: &[u8]) -> Option<PdataInput> {
        PdataInput::arbitrary_take_rest(Unstructured::new(bytes)).ok()
    }

    pub fn text_len(&self) -> u32 {
        if self.full_text {
            return 16 * (1 + u32::from(self.text_units) % MAX_TEXT_UNITS);
        }
        let blocks: u32 = self
            .blocks
            .iter()
            .map(|b| {
                if matches!(b, Block::Switch { .. }) {
                    2
                } else {
                    1
                }
            })
            .sum();
        let units = blocks + u32::from(self.text_units) % COMPACT_EXTRA_UNITS;
        16 * units.clamp(1, MAX_TEXT_UNITS)
    }
}

/// The image an input describes, with what the oracle needs to know of it.
pub struct Built {
    pub file: Vec<u8>,
    pub text_len: u32,
    /// `.text` as the reader maps it: its `VirtualSize` rounded up to the
    /// page, the tail zero fill — code the reader decodes where no entry
    /// covers it.
    pub code_len: u32,
    pub size_of_image: u32,
    /// The `.pdata` entries as written, `(begin, end, unwind)`.
    pub pdata: Vec<(u32, u32, u32)>,
    pub pdata_rva: u32,
    /// The caller's ranges as the door takes them.
    pub caller: Vec<PeRuntimeFunction>,
}

/// Lay the input out as an x64 PE: `.text` at [`TEXT`], then `.rdata`
/// (the jump tables, the `UNWIND_INFO`s, the Guard CF table and the load
/// configuration), then `.pdata`.
pub fn build(input: &PdataInput) -> Built {
    let text_len = input.text_len();
    let rdata_rva = (TEXT + text_len).next_multiple_of(0x1000);
    let blocks: Vec<Block> = if input.blocks.is_empty() {
        vec![Block::Leaf]
    } else {
        input.blocks.clone()
    };
    // `.rdata`: jump tables first, grown as the switches are laid out.
    let mut rdata: Vec<u8> = Vec::new();
    let mut text: Vec<u8> = Vec::with_capacity(text_len as usize);
    let va = |rva: u32| PREFERRED_BASE_64 + u64::from(rva);
    // The blocks in order — cycled to fill a full `.text`, laid out once
    // and followed by filler otherwise.
    let mut next = blocks.iter().cycle().take(if input.full_text {
        usize::MAX
    } else {
        blocks.len()
    });
    while (text.len() as u32) < text_len {
        let at = TEXT + text.len() as u32;
        let room = text_len - text.len() as u32;
        match next.next().unwrap_or(&Block::Filler) {
            Block::Leaf => text.extend_from_slice(&[
                0x48, 0x83, 0xEC, 0x28, 0x8B, 0xC1, 0x48, 0x83, 0xC4, 0x28, 0xC3, 0xCC, 0xCC, 0xCC,
                0xCC, 0xCC,
            ]),
            Block::Filler => text.extend_from_slice(&[0xCC; 16]),
            Block::Raw(bytes) => text.extend_from_slice(bytes),
            Block::Switch {
                bound,
                bad,
                bad_target,
            } if room >= 32 => {
                let table_rva = rdata_rva + rdata.len() as u32;
                let ret = at + 22;
                let entries = u32::from(*bound) % MAX_SWITCH_ENTRIES + 1;
                let bound = entries - 1;
                for i in 0..entries {
                    let target = if i == u32::from(*bad) % entries {
                        u64::from(*bad_target)
                    } else {
                        va(ret)
                    };
                    rdata.extend_from_slice(&target.to_le_bytes());
                }
                let mut code = Vec::with_capacity(32);
                code.extend_from_slice(&[0x81, 0xF9]);
                code.extend_from_slice(&bound.to_le_bytes());
                // ja ret: from the end of this 6-byte jcc (at + 12).
                code.extend_from_slice(&[0x0F, 0x87]);
                code.extend_from_slice(&(ret - (at + 12)).to_le_bytes());
                // lea rdx, [rip + table]: rip is at + 19.
                code.extend_from_slice(&[0x48, 0x8D, 0x15]);
                code.extend_from_slice(&(table_rva.wrapping_sub(at + 19)).to_le_bytes());
                // jmp qword [rdx + rcx*8]
                code.extend_from_slice(&[0xFF, 0x24, 0xCA]);
                debug_assert_eq!(code.len() as u32, 22);
                code.push(0xC3);
                code.resize(32, 0xCC);
                text.extend_from_slice(&code);
            }
            Block::Switch { .. } => text.extend_from_slice(&[0xCC; 16]),
        }
    }
    text.truncate(text_len as usize);
    // The entries, sorted by begin (unless asked not to), clamped into
    // `.text`; `len` 0 is one byte.
    let mut entries: Vec<Entry> = input.entries.iter().take(MAX_ENTRIES).copied().collect();
    if !input.unsorted {
        entries.sort_by_key(|e| u32::from(e.begin) % text_len);
    }
    let n = entries.len();
    let placed: Vec<(u32, u32)> = entries
        .iter()
        .map(|e| {
            let begin = u32::from(e.begin) % text_len;
            let len = 1 + u32::from(e.len) % (text_len - begin);
            (TEXT + begin, TEXT + begin + len)
        })
        .collect();
    // `UNWIND_INFO`s, 4-aligned, after the jump tables: a plain one (version
    // 1, no codes) is 4 bytes; a chained one is followed by the parent's
    // `RUNTIME_FUNCTION` (12 bytes).
    rdata.resize(rdata.len().next_multiple_of(4), 0);
    let mut unwind_rva = Vec::with_capacity(n);
    for e in &entries {
        let at = rdata_rva + rdata.len() as u32;
        match e.unwind {
            Unwind::ChainedTo(_) => {
                rdata.extend_from_slice(&[CHAININFO_BYTE, 0, 0, 0]);
                rdata.extend_from_slice(&[0u8; 12]);
            }
            _ => rdata.extend_from_slice(&[1, 0, 0, 0]),
        }
        unwind_rva.push(at);
    }
    // The `.pdata` table goes after `.rdata`, so its RVA is known once the
    // Guard CF table and the load configuration are placed.
    let guard_at = rdata.len();
    if input.guard_cf.is_some() {
        // Four real entries, which a `table_rva` of 0 names; the count stays
        // the fuzzer's.
        for k in 0..4u32 {
            rdata.extend_from_slice(&(TEXT + 16 * k).to_le_bytes());
        }
    }
    let load_config_at = rdata.len().next_multiple_of(8);
    if input.guard_cf.is_some() {
        rdata.resize(load_config_at + 0x94, 0);
    }
    let rdata_len = rdata.len().max(1) as u32;
    let pdata_rva = (rdata_rva + rdata_len).next_multiple_of(0x1000);
    let unwind_of = |i: usize| -> u32 {
        match entries[i].unwind {
            Unwind::Own | Unwind::ChainedTo(_) => unwind_rva[i],
            Unwind::IndirectTo(to) => (pdata_rva + 12 * (usize::from(to) % n) as u32) | 1,
            Unwind::Raw(rva) => rva,
        }
    };
    let pdata: Vec<(u32, u32, u32)> = (0..n)
        .map(|i| (placed[i].0, placed[i].1, unwind_of(i)))
        .collect();
    for (i, e) in entries.iter().enumerate() {
        if let Unwind::ChainedTo(to) = e.unwind {
            let p = usize::from(to) % n;
            let at = (unwind_rva[i] - rdata_rva) as usize + 4;
            rdata[at..at + 4].copy_from_slice(&pdata[p].0.to_le_bytes());
            rdata[at + 4..at + 8].copy_from_slice(&pdata[p].1.to_le_bytes());
            rdata[at + 8..at + 12].copy_from_slice(&pdata[p].2.to_le_bytes());
        }
    }
    let mut fixture = Fixture::x64();
    if let Some(g) = &input.guard_cf {
        let lc = load_config_at;
        rdata[lc..lc + 4].copy_from_slice(&0x94u32.to_le_bytes());
        let table = if g.table_rva == 0 {
            va(rdata_rva + guard_at as u32)
        } else {
            va(g.table_rva)
        };
        write64(&mut rdata, lc + 0x80, table);
        write64(&mut rdata, lc + 0x88, u64::from(g.count));
        rdata[lc + 0x90..lc + 0x94].copy_from_slice(&g.flags.to_le_bytes());
        fixture = fixture.directory(10, rdata_rva + lc as u32, 0x94);
    }
    let pdata_len = (n as u32 * 12).max(12);
    let size_of_image = pdata_rva + pdata_len.next_multiple_of(0x1000);
    let mut fixture = fixture
        .size_of_image(size_of_image)
        .section(Section::new(".text", TEXT, 0x6000_0020, text))
        .section(Section::new(".rdata", rdata_rva, 0x4000_0040, rdata));
    if n > 0 {
        fixture = fixture.exception_directory(pdata_rva, &build_exception_blob(&pdata));
    }
    let caller = input
        .caller_ranges
        .iter()
        .map(|&(b, l)| {
            let begin = u32::from(b) % text_len;
            let len = 1 + u32::from(l) % (text_len - begin);
            PeRuntimeFunction {
                begin: TEXT + begin,
                end: TEXT + begin + len,
                unwind_info: 0,
            }
        })
        .collect();
    Built {
        file: fixture.build(),
        text_len,
        code_len: text_len.next_multiple_of(0x1000),
        size_of_image,
        pdata,
        pdata_rva,
        caller,
    }
}

/// The image's decode budget: `min(MAX_DECODE_BYTES_PER_IMAGE,
/// MAX_DECODE_BYTES_PER_IMAGE_BYTE × SizeOfImage)`.
pub fn budget(size_of_image: u32) -> u64 {
    MAX_DECODE_BYTES_PER_IMAGE.min(MAX_DECODE_BYTES_PER_IMAGE_BYTE * u64::from(size_of_image))
}

/// Whether the entry `(begin, end, unwind)` of `file`'s image is a chained
/// fragment, by the reader's own rule read from the image: its unwind is
/// `RUNTIME_FUNCTION_INDIRECT`, or the `UNWIND_INFO` it names sets
/// `UNW_FLAG_CHAININFO`.
fn is_fragment(image: &PeImage, unwind: u32) -> bool {
    if unwind & 1 != 0 {
        return true;
    }
    let mut flags = [0u8; 1];
    image
        .as_memory()
        .read(image.base() + u64::from(unwind), &mut flags)
        .is_ok()
        && (flags[0] >> 3) & 0x4 != 0
}

/// The documented bound on the bytes the `.pdata` doors decode: each byte
/// of `.text` once per distinct unit covering it, which is at most one
/// (the entry holding it, or the gap it is in) plus one per chained
/// fragment covering it.
pub fn pdata_bound(image: &PeImage, built: &Built) -> u64 {
    let len = built.code_len as usize;
    // +1 at a fragment's begin, -1 at its end: the count covering each byte
    // by one prefix sum, linear in the table and the section.
    let mut delta = vec![0i64; len + 1];
    for &(begin, end, unwind) in &built.pdata {
        if is_fragment(image, unwind) {
            let b = (begin - TEXT) as usize;
            let e = ((end - TEXT) as usize).min(len);
            if b < e {
                delta[b] += 1;
                delta[e] -= 1;
            }
        }
    }
    let mut covering = 0i64;
    let mut bound = 0u64;
    for d in delta.iter().take(len) {
        covering += d;
        bound += 1 + covering as u64;
    }
    bound
}

/// The `PE0064` summary's count of bytes decoded.
pub fn decoded_bytes(diagnostics: &Diagnostics) -> Option<u64> {
    let summary = diagnostics.by_code("PE0064").first()?.to_string();
    let (before, _) = summary.split_once(" byte(s) of code decoded for them")?;
    before.rsplit(' ').next()?.parse().ok()
}

/// The longest one diagnostic's text may be: a sentence and the few
/// addresses it names (fix round 1).
pub const MAX_DIAGNOSTIC_TEXT: usize = 4096;

/// Whether `PE0063` names the image decode budget as spent.
fn decode_budget_named(diagnostics: &Diagnostics) -> bool {
    diagnostics
        .by_code("PE0063")
        .iter()
        .any(|d| d.to_string().contains("image decode budget"))
}

type Door = Result<(Vec<PtrTable>, Diagnostics), PointerTablesError>;

/// The decode half of the oracle for one door's answer.
fn hold_decode(
    door: &str,
    found: &Door,
    bound: u64,
    budget: u64,
    text_len: u32,
) -> Result<Option<u64>, String> {
    let Ok((_, diagnostics)) = found else {
        return Ok(None);
    };
    // A diagnostic names what it found; it does not copy the input into
    // its text (fix round 1: PE0060 named every range of a function of a
    // thousand fragments, 16 KB a message, 1 MB for one image).
    if let Some(long) = diagnostics
        .iter()
        .map(|d| d.to_string())
        .find(|text| text.len() > MAX_DIAGNOSTIC_TEXT)
    {
        return Err(format!(
            "{door}: a diagnostic of {} bytes, above {MAX_DIAGNOSTIC_TEXT}: {}…",
            long.len(),
            long.chars().take(200).collect::<String>()
        ));
    }
    let Some(decoded) = decoded_bytes(diagnostics) else {
        return Err(format!(
            "{door}: the result has no PE0064 summary with the bytes decoded"
        ));
    };
    if decoded > budget {
        return Err(format!(
            "{door}: {decoded} bytes decoded, above the image decode budget of {budget}"
        ));
    }
    if decoded > bound {
        return Err(format!(
            "{door}: {decoded} bytes decoded, above the documented bound of {bound} (each byte of a {text_len}-byte .text, as mapped, once per distinct unit covering it)"
        ));
    }
    if decode_budget_named(diagnostics) && decoded + u64::from(text_len) <= budget {
        return Err(format!(
            "{door}: PE0063 names the image decode budget ({budget}) as spent, but {decoded} bytes were decoded and no unit can ask for more than the {text_len}-byte .text: {:?}",
            diagnostics.by_code("PE0063")
        ));
    }
    Ok(Some(decoded))
}

/// What [`check`] measured.
#[derive(Debug, Clone, Default)]
pub struct Checked {
    /// The entries written.
    pub entries: usize,
    /// Per door, the bytes decoded (`None`: the door refused the image).
    pub decoded: Vec<(&'static str, Option<u64>)>,
    /// The asks the cancellable door made, and whether the probe said
    /// cancel inside them.
    pub asks: usize,
    pub cancelled: bool,
    pub usage: Usage,
    /// The unchanged peak-memory oracle bound, for headroom reports.
    pub peak_limit: u64,
    /// The bytes the doors may decode: [`pdata_bound`] and the caller's
    /// ranges.
    pub decode_bound: u64,
    /// Whole scans run.
    pub scans: u32,
    /// The work's CPU time for all of them.
    pub cpu: std::time::Duration,
    /// What [`check`] allowed them ([`cpu_bound`]), for the record.
    pub cpu_limit: std::time::Duration,
}

/// A probe that answers "cancel" from ask `at` on, and counts the asks.
fn counting_probe(
    at: usize,
) -> (
    CancelProbe,
    Arc<AtomicUsize>,
    Arc<std::sync::Mutex<Option<CancelMark>>>,
) {
    let asks = Arc::new(AtomicUsize::new(0));
    let mark = Arc::new(std::sync::Mutex::new(None));
    let (a, m) = (asks.clone(), mark.clone());
    let probe: CancelProbe = Arc::new(move || {
        let k = a.fetch_add(1, Ordering::Relaxed) + 1;
        if k >= at {
            let mut mark = m.lock().unwrap_or_else(|e| e.into_inner());
            if mark.is_none() {
                *mark = Some(CancelMark {
                    thread: std::thread::current().id(),
                    cycles: thread_clock::thread_cycles(),
                    wall: std::time::Instant::now(),
                });
            }
            true
        } else {
            false
        }
    });
    (probe, asks, mark)
}

/// Where and when the probe first said "cancel".
struct CancelMark {
    thread: std::thread::ThreadId,
    cycles: Option<u64>,
    wall: std::time::Instant,
}

/// The latency R8 promises: from the probe's "cancel" to the door's
/// return, of the calling thread's own CPU time.
pub const CANCEL_LATENCY: std::time::Duration = std::time::Duration::from_millis(100);

/// Build the image, run every door, and hold them to the oracle.
pub fn check(input: &PdataInput) -> Result<Checked, String> {
    super::alloc::assert_installed("pointer_tables");
    let built = build(input);
    let ((result, usage), cpu) = super::work::timed(|| measure(|| run(input, &built)));
    let mut checked = result?;
    checked.usage = usage;
    checked.cpu = cpu;
    let bound = peak_bound(&built, checked.decode_bound);
    checked.peak_limit = bound;
    if usage.peak as u64 > bound {
        return Err(format!(
            "an image of SizeOfImage {} with {} .pdata entries and a decode bound of {} held {} bytes at its peak, above the bound of {bound} (8 per image byte, 64 per byte the doors may decode, 256 per entry and 2 MiB)",
            built.size_of_image,
            built.pdata.len(),
            checked.decode_bound,
            usage.peak
        ));
    }
    let work = work_units(&built, checked.decode_bound);
    let limit = cpu_bound(work, checked.scans);
    checked.cpu_limit = limit;
    if cpu > limit {
        return Err(format!(
            "{} scans of an image of {work} work units (SizeOfImage, the bytes the doors may decode, 64 per entry) took {cpu:?} of the work's CPU, above the linear bound of {limit:?} ({CPU_PER_WORK_UNIT:?} per unit per scan and {CPU_BASE:?}): work that grows faster than the input, which no allocation shows",
            checked.scans
        ));
    }
    Ok(checked)
}

/// The heap every door together may hold at its peak — derived from the
/// input the generator laid out, not from the image's size alone (task
/// FUZZ fix round 1, review M6: `128 × SizeOfImage` grew with the jump
/// tables, 130 MiB for a switch-heavy image, where finding 1's 8 MB would
/// have passed):
///
/// * the image's copies — the file, the loaded image, the module's section
///   views, the parsed image's: 8 per image byte;
/// * the decoded code a scan keeps while it works, about 26 bytes per byte
///   of code (an `iced_x86::Instruction` is 40 bytes, the shortest common
///   instruction two), for at most `decode_bound` bytes — every byte of the
///   code section once per unit covering it, and the caller's ranges — with
///   growth slack: 64 per byte;
/// * each `.pdata` entry's function, unit and index: 256 bytes;
/// * what a door holds whatever the image: 2 MiB (measured: an image of
///   16 KiB whose table is refused peaks at 0.65 MB, debug build).
pub fn peak_bound(built: &Built, decode_bound: u64) -> u64 {
    8 * u64::from(built.size_of_image)
        + 64 * decode_bound
        + 256 * built.pdata.len() as u64
        + (2 << 20)
}

/// The work one whole scan does, in units linear in what the input laid
/// out: the image's bytes (the data scan reads every section once), the
/// bytes the doors may decode, and 64 per `.pdata` entry (its unit, its
/// chain, its index).
pub fn work_units(built: &Built, decode_bound: u64) -> u64 {
    u64::from(built.size_of_image) + decode_bound + 64 * built.pdata.len() as u64
}

/// The work's CPU time (`work::timed`) per work unit per scan, and per
/// input, that [`check`] allows: measured in the replay's debug build — the slow one;
/// the fuzz build is optimised — over the committed seeds and 400 corpus
/// inputs, the most per unit was 330 ns (fix round 1), and this is
/// ten times that. A scan whose work grows faster than the image — a walk
/// quadratic in the entries, say, which allocates nothing — passes it long
/// before libFuzzer's time limit would name it (review M5).
pub const CPU_PER_WORK_UNIT: std::time::Duration = std::time::Duration::from_nanos(3_300);

/// What any input may take whatever its size: the process's and the
/// probe's fixed costs.
pub const CPU_BASE: std::time::Duration = std::time::Duration::from_millis(20);

/// [`CPU_PER_WORK_UNIT`] × `work` × `scans` + [`CPU_BASE`].
pub fn cpu_bound(work: u64, scans: u32) -> std::time::Duration {
    CPU_PER_WORK_UNIT * u32::try_from(work.saturating_mul(u64::from(scans))).unwrap_or(u32::MAX)
        + CPU_BASE
}

fn run(input: &PdataInput, built: &Built) -> Result<Checked, String> {
    let image = PeImage::load(&built.file)
        .map_err(|error| format!("the generator built an image PeImage refuses: {error:#}"))?;
    let budget = budget(built.size_of_image);
    let bound = pdata_bound(&image, built);
    let caller_bytes: u64 = built
        .caller
        .iter()
        .map(|f| u64::from(f.end - f.begin))
        .sum();
    let mut checked = Checked {
        entries: built.pdata.len(),
        decode_bound: bound + caller_bytes,
        ..Checked::default()
    };
    let pdata = rdex::read_pe_exception_directory(&image).unwrap_or_default();
    // The empty-slice door: every primary of `.pdata` with its fragments
    // and the code between the entries — the door a consumer calls.
    let door = "pointer_tables_with_diagnostics (no functions)";
    let found = pointer_tables::pointer_tables_with_diagnostics(&image, None, &[]);
    checked.decoded.push((
        door,
        hold_decode(door, &found, bound, budget, built.code_len)?,
    ));
    checked.scans += 1;
    // Each door's answer is held to the oracle and let go: the peak is one
    // door's, plus the probed `.pdata` answer R8 compares.
    drop(found);
    // The `.pdata` door, through R8's cancellable one with a probe that
    // never cancels: one scan serves both, and counts the asks.
    let parsed = ParsedImage::new(&image);
    let (probe, asks, _) = counting_probe(usize::MAX);
    let options = PointerTableOptions::new().with_cancel(probe);
    let probed =
        pointer_tables::pointer_tables_from_parsed_with(&parsed, None, &pdata, None, &options);
    let door = "pointer_tables_from_parsed_with (the .pdata functions, a probe that never cancels)";
    checked.decoded.push((
        door,
        hold_decode(door, &probed, bound, budget, built.code_len)?,
    ));
    checked.scans += 1;
    if !built.caller.is_empty() {
        let door = "pointer_tables_with_diagnostics (the caller's ranges)";
        let found = pointer_tables::pointer_tables_with_diagnostics(&image, None, &built.caller);
        let decoded = hold_decode(door, &found, bound + caller_bytes, budget, built.code_len)?;
        checked.decoded.push((door, decoded));
        checked.scans += 1;
        drop(found);
    }
    if input.memory_door {
        let memory = image.as_memory();
        let found = pointer_tables::pointer_tables_from_memory_with_diagnostics(
            &memory,
            image.base(),
            None,
            &[],
        );
        let door = "pointer_tables_from_memory_with_diagnostics (no functions)";
        checked.decoded.push((
            door,
            hold_decode(door, &found, bound, budget, built.code_len)?,
        ));
        checked.scans += 1;
    }
    if let Some(f) = pdata.first() {
        let _ = pointer_tables::jump_tables_in_with_diagnostics(&image, f);
    }
    let n = asks.load(Ordering::Relaxed);
    checked.asks = n;
    if !input.r8 {
        return Ok(checked);
    }
    // R8, on the inputs that ask: the probe that never cancels changed
    // nothing (the same door without it), and a probe that cancels at ask
    // `at` is obeyed within R8's latency.
    let plain = pointer_tables::pointer_tables_with_diagnostics(&image, None, &pdata);
    checked.scans += 1;
    if probed != plain {
        return Err(format!(
            "a probe that never cancels changed the answer of pointer_tables_from_parsed_with: {probed:?} against {plain:?}"
        ));
    }
    let at = 1 + usize::from(input.cancel_at) % (n + 1);
    let (probe, _, mark) = counting_probe(at);
    let options = PointerTableOptions::new().with_cancel(probe);
    let found =
        pointer_tables::pointer_tables_from_parsed_with(&parsed, None, &pdata, None, &options);
    checked.scans += 1;
    let returned = (
        std::thread::current().id(),
        thread_clock::thread_cycles(),
        std::time::Instant::now(),
    );
    if at > n {
        if found != plain {
            return Err(format!(
                "a probe asked {n} times that says cancel only at ask {at} changed the answer: {found:?} against {plain:?}"
            ));
        }
        return Ok(checked);
    }
    checked.cancelled = true;
    if !matches!(found, Err(PointerTablesError::Cancelled)) {
        return Err(format!(
            "the probe said cancel at ask {at} of the {n} the door makes, and the door answered {found:?}, not Cancelled"
        ));
    }
    let mark = mark.lock().unwrap_or_else(|e| e.into_inner());
    let Some(mark) = mark.as_ref() else {
        return Err(format!(
            "the door answered Cancelled with the probe set to cancel at ask {at}, and the probe never said so"
        ));
    };
    // The calling thread's CPU time from the cancel to the return, when
    // the cancel was asked on it (always, without `parallel`); a worker's
    // ask is judged on the wall clock, whose host noise this can only add
    // to.
    let latency = match (mark.thread == returned.0, mark.cycles, returned.1) {
        (true, Some(then), Some(now)) => thread_clock::cycles_to_cpu(now.saturating_sub(then))
            .unwrap_or_else(|| returned.2 - mark.wall),
        _ => returned.2 - mark.wall,
    };
    if latency > CANCEL_LATENCY {
        return Err(format!(
            "the probe said cancel at ask {at} of {n}, and the door returned Cancelled {latency:?} later, past R8's {CANCEL_LATENCY:?}"
        ));
    }
    Ok(checked)
}

// ---------------------------------------------------------------------------
// The seeds: R13's shapes, written as inputs
// ---------------------------------------------------------------------------

/// `.text` of 16 KiB, the most the input describes.
const SEED_TEXT_UNITS: u16 = (MAX_TEXT_UNITS - 1) as u16;
const SEED_TEXT: u32 = 16 * MAX_TEXT_UNITS;

/// An entry `[begin, end)` of `.text` (offsets), as the input spells it.
fn span(begin: u32, end: u32, unwind: Unwind) -> Entry {
    assert!(begin < end && end <= SEED_TEXT, "a seed entry inside .text");
    Entry {
        begin: begin as u16,
        len: (end - begin - 1) as u16,
        unwind,
    }
}

fn seed(blocks: Vec<Block>, entries: Vec<Entry>) -> PdataInput {
    PdataInput {
        text_units: SEED_TEXT_UNITS,
        full_text: true,
        blocks,
        entries,
        unsorted: false,
        memory_door: true,
        guard_cf: None,
        caller_ranges: Vec::new(),
        r8: true,
        cancel_at: 3,
    }
}

fn switchy() -> Vec<Block> {
    vec![
        Block::Leaf,
        Block::Switch {
            bound: 7,
            bad: 255,
            bad_target: 0,
        },
        Block::Filler,
        Block::Leaf,
    ]
}

/// The seeds, by name: an honest table, R13's fuzz shape, its reviews'
/// shapes (a) to (f) and the residual one, a cycle through the whole
/// table, `CHAININFO` chains, a partial-overlap staircase, an unsorted
/// table, caller ranges, and a Guard CF table.
pub fn seeds() -> Vec<(&'static str, PdataInput)> {
    let end = SEED_TEXT - 0x100;
    let mut out = Vec::new();
    // Every 16-byte function its own entry, a switch among them.
    let honest: Vec<Entry> = (0..128u32)
        .map(|i| span(i * 64, i * 64 + 48, Unwind::Own))
        .collect();
    out.push(("honest-table-with-switches", seed(switchy(), honest)));
    // The same shape compact: the blocks once, an entry each, no full
    // `.text`, no R8 pair — the size most inputs are (fix round 1, I3).
    let mut compact = seed(
        switchy(),
        vec![
            span(0, 16, Unwind::Own),
            span(16, 48, Unwind::Own),
            span(64, 80, Unwind::ChainedTo(0)),
        ],
    );
    compact.full_text = false;
    compact.text_units = 0;
    compact.r8 = false;
    compact.memory_door = false;
    out.push(("compact-switches", compact));
    // R13: every entry from its begin to 0x100 short of the end of `.text`.
    let nested: Vec<Entry> = (0..90u32)
        .map(|i| span(i * 0xB0, end, Unwind::Own))
        .collect();
    out.push(("r13-nested-to-the-end", seed(vec![Block::Leaf], nested)));
    // (a) each nested entry followed by an indirect fragment naming it.
    let mut a = Vec::new();
    for i in 0..45u32 {
        let index = a.len() as u16;
        a.push(span(i * 0xB0, end, Unwind::Own));
        a.push(span(
            i * 0xB0 + 0x10,
            i * 0xB0 + 0x20,
            Unwind::IndirectTo(index),
        ));
    }
    out.push(("r13a-nested-with-fragments", seed(vec![Block::Leaf], a)));
    // (b) each nested entry a fragment of a 16-byte primary after it.
    let mut b = vec![span(0, end, Unwind::Own)];
    for i in 1..45u32 {
        let primary = b.len() as u16 + 1;
        b.push(span(i * 0xB0, end, Unwind::IndirectTo(primary)));
        b.push(span(i * 0xB0 + 0x10, i * 0xB0 + 0x20, Unwind::Own));
    }
    out.push(("r13b-nested-as-fragments", seed(vec![Block::Leaf], b)));
    // (c) the outer entry a fragment of the first nested one: a cycle.
    let c: Vec<Entry> = (0..90u32)
        .map(|i| {
            span(
                i * 0xB0,
                end,
                if i == 0 {
                    Unwind::IndirectTo(1)
                } else {
                    Unwind::Own
                },
            )
        })
        .collect();
    out.push(("r13c-nested-under-a-cycle", seed(vec![Block::Leaf], c)));
    // (e) and (f): every nested entry a fragment of one primary in the tail.
    for (name, outer_too) in [
        ("r13e-fragments-of-one-primary", true),
        ("r13f-fragments-of-one-primary-outer-own", false),
    ] {
        let mut e: Vec<Entry> = (0..90u32)
            .map(|i| {
                let unwind = if i == 0 && !outer_too {
                    Unwind::Own
                } else {
                    Unwind::IndirectTo(90)
                };
                span(i * 0xB0, end, unwind)
            })
            .collect();
        e.push(span(end, end + 0x10, Unwind::Own));
        out.push((name, seed(vec![Block::Leaf], e)));
    }
    // The residual class: 64 primaries in the tail, each with a fragment
    // nested in one outer entry.
    let outer_end = SEED_TEXT - 0x1000;
    let mut r = vec![span(0, outer_end, Unwind::Own)];
    for j in 0..64u32 {
        r.push(span(
            0x10 + 0x10 * j,
            outer_end - 0x800,
            Unwind::IndirectTo((65 + j) as u16),
        ));
    }
    for j in 0..64u32 {
        r.push(span(
            outer_end + 0x10 * j,
            outer_end + 0x10 * j + 0x10,
            Unwind::Own,
        ));
    }
    out.push(("r13-residual-foreign-chains", seed(vec![Block::Leaf], r)));
    // One cycle through the whole table: O_k a fragment of M_{k+1}, M_k
    // nested in O_k.
    let pairs = 2000u32;
    let mut cycle = Vec::new();
    for k in 0..pairs {
        let base = 4 * k;
        cycle.push(span(
            base,
            base + 4,
            Unwind::IndirectTo((2 * ((k + 1) % pairs) + 1) as u16),
        ));
        cycle.push(span(base + 1, base + 2, Unwind::Own));
    }
    out.push(("r13-one-long-cycle", seed(vec![Block::Leaf], cycle)));
    // `UNW_FLAG_CHAININFO`: each entry chained to the next, the last to the
    // first — a loop the unwinder's depth bound refuses.
    let chained: Vec<Entry> = (0..64u32)
        .map(|i| {
            span(
                i * 0x100,
                i * 0x100 + 0x80,
                Unwind::ChainedTo(((i + 1) % 64) as u16),
            )
        })
        .collect();
    out.push(("chaininfo-loop", seed(switchy(), chained)));
    // A staircase: each entry ends 0x50 past the next one's begin.
    let stairs: Vec<Entry> = (0..90u32)
        .map(|i| span(i * 0xB0, i * 0xB0 + 0x100, Unwind::Own))
        .collect();
    out.push(("partial-overlap-staircase", seed(switchy(), stairs)));
    // Begins that do not ascend: the reader refuses the table.
    let mut unsorted = seed(
        switchy(),
        vec![
            span(0x200, 0x300, Unwind::Own),
            span(0x100, 0x180, Unwind::Own),
        ],
    );
    unsorted.unsorted = true;
    out.push(("unsorted-table", unsorted));
    // Caller ranges over the whole of `.text`, overlapping.
    let mut caller = seed(switchy(), Vec::new());
    caller.caller_ranges = (0..60u16).map(|i| (i * 0x100, 0x3000)).collect();
    out.push(("caller-ranges-overlapping", caller));
    // A Guard CF table of the four entries present, over a tiny image.
    let mut guard = seed(vec![Block::Leaf], vec![span(0, 16, Unwind::Own)]);
    guard.text_units = 0;
    guard.entries = vec![Entry {
        begin: 0,
        len: 15,
        unwind: Unwind::Own,
    }];
    guard.guard_cf = Some(GuardCf {
        table_rva: 0,
        count: 4,
        flags: 0,
    });
    out.push(("guard-cf-four-entries", guard));
    out
}
