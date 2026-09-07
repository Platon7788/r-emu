//! Which Windows APIs does shipped code actually *call*, and from where?
//!
//! # Why this is not just "read the import table"
//!
//! An import table says what a whole program needs to load. `rdex` does not
//! load programs: it calls **one function** out of a dump or an image and wants
//! it to reach the end. Those are different sets, and the difference is most of
//! the table — a DLL's import directory carries the registry, service-control
//! and localisation entries some cold path uses once, alongside the four CRT
//! memory routines every function on every path touches.
//!
//! So the number this module reports is **call sites in anchored code**, not
//! entries in a table, and it is taken with the technique
//! `docs/research/2026-09-02-real-binary-coverage.md` §3.3a validated: recursive
//! descent from seeds the linker published — the export directory, the entry
//! point, and (on x64) every `.pdata` function start — never a linear sweep. A
//! linear sweep over `.text` already cost this project a 32x over-count once,
//! and an import measurement taken that way would be wrong the same way: an IAT
//! slot address sitting in a jump table decodes as `call [mem]` from the right
//! offset just as readily as `62` decodes as `BOUND`.
//!
//! # The three call forms that are counted
//!
//! 1. **Direct indirect call through the slot** — `call qword ptr [rip+d]` at
//!    64 bits, `call dword ptr [abs32]` at 32 bits, and the `jmp` forms of both
//!    (a tail call into an import).
//! 2. **Through the import thunk** — the linker emits `jmp [__imp_Foo]` and
//!    ordinary code does `call thunk`. Counting only form 1 would miss every
//!    caller in an image built that way, so thunks are located first (by an
//!    exhaustive byte scan for the `FF 25` shape, resolved against the IAT) and
//!    a direct call or jump to one is attributed to its import.
//! 3. Nothing else. `mov rax, [__imp_Foo]; call rax` and vtable dispatch are
//!    **not** counted, are stated as the method's known under-count, and are
//!    what [`Recall`] measures.
//!
//! # The control, and why it is the shape it is
//!
//! §3.3a's control was ring-0 instructions in user-mode DLLs: a set whose true
//! count is known to be zero, pushed through the same pipeline to prove the
//! pipeline does not manufacture hits. The equivalent here is a **decoy IAT** —
//! the same slot addresses displaced clear of the real import address table.
//! Every site the pipeline reports against a decoy is a site it invented. See
//! [`Recall::decoy_sites`].
//!
//! # What it measured the first time, so the numbers cannot be lost
//!
//! Over the checked-in sample (101 binaries present, 58 x64 + 43 x86), on
//! 2026-09-06, for plan item **X10**:
//!
//! * **The anchoring discount does not reproduce for imports.** `BOUND` kept
//!   253 of 24,210 sites — a 32x discount. Here import-table breadth and
//!   anchored-call breadth agree to about **1.03x**, and **10,166 of 11,238
//!   distinct imported names (90.5%) really are called from anchored code**.
//!   An IAT slot address is a specific pointer; data does not accidentally
//!   match `FF 15 <that displacement>` the way it matches a one-byte `62`.
//!   Anchoring is still the right method — it is what makes the controls below
//!   sayable — but nobody should claim it corrected a ranking here.
//! * **What is wrong with the denominator is its shape.** Of 11,238 names only
//!   **264 are imported by 25 of the 101 binaries, 85 by 50, and 7 by 90.**
//! * **Recall.** Anchored instruction starts as a fraction of a linear sweep:
//!   **79.54%** at 64 bits (the `.pdata` seeds are the compiler's own map),
//!   **23.14%** at 32 bits — which reproduces §3.3a's independently-measured
//!   23.33% to two-tenths of a point, from a separate implementation. Call
//!   sites against the credulous byte scan: **97.30%** x64, **41.64%** x86, so
//!   every 32-bit count is a floor.
//! * **The zero control holds: 0 decoy sites at both widths, all 101 files.**
//! * **The positive control holds: 608 of 623 (binary, must-be-called
//!   function) pairs** show an anchored site, and all fifteen misses have zero
//!   byte-scan positions too — the uncounted register form, not a missed call
//!   form. That form is bounded at **3,160 positions against 674,905 sites,
//!   0.47%**.
//! * **Depth is the ranking that matters.** From 43,371 entry points, the
//!   median reaches **2** distinct imports within three calls, p90 18, mean
//!   6.58 — and **28.9% reach none at all**. `rdex`'s shim set took that to
//!   30.6% at nineteen, 36.6% at eighty-six, 38.8% at a hundred and
//!   twenty-six and **39.4% at a hundred and forty-one**; the top 640 names by
//!   depth reach 62.4%. Across almost the whole curve the *median gap is one*:
//!   the typical uncovered function is short by exactly one API, and which one
//!   varies.
//! * **Rank is a ceiling and the marginal gain is the value**, which this tool
//!   exists to make cheap to check: one `--have` run per candidate, nineteen
//!   seconds each over the whole sample. The 126→141 wave measured
//!   thirty-seven candidate clusters that way and took the fifth-largest,
//!   because the four above it were refusals. `SetUnhandledExceptionFilter`
//!   ranks 27th by depth (1,717 entry points) and buys **2**; the whole
//!   37-name CRT tail buys **23**; the x64 unwinder trio buys **795** and is
//!   still refused. See `docs/plans/production.md`'s X10 item for the table.
//! * **Raw site count is the wrong ranking and fails loudly here**: the top
//!   four rows of the 674,905-site census are Rust runtime symbols imported by
//!   *two* binaries, above `memset`'s 16,834 sites across 77. That is
//!   `docs/plans/production.md`'s AES story reproducing itself.
//!
//! Plan item X10 carries the tiering these numbers order.
//!
//! Two bugs were found on the way to those numbers and both were in the
//! *comparison* rather than the subject — the same shape as the two rankings
//! `docs/plans/production.md` has already had to retract. A REX prefix made the
//! byte scan and the decode disagree by one byte and read 1.49% recall where
//! the truth was 97.58%; and seeding the call graph from every address the
//! descent queued made every branch target a function, which halved the 32-bit
//! depth figures. Both are pinned by tests below
//! (`a_rex_prefixed_iat_call_is_found_by_both_the_decode_and_the_byte_scan`,
//! `a_branch_target_inside_a_function_is_not_a_function`).

use std::collections::{BTreeMap, HashMap, HashSet};

use iced_x86::{Decoder, DecoderOptions, FlowControl, Instruction, OpKind, Register};

use crate::pe::{self, Pe};

/// One `(DLL, function)` pair out of an import directory, with the address of
/// the IAT slot it occupies — the address code will call through.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Import {
    /// Lowercased: `KERNEL32.dll` and `kernel32.dll` are the same DLL and must
    /// not be two rows of a ranking.
    pub dll: String,
    /// The name as written, or `#<ordinal>` when the import is by ordinal.
    pub name: String,
    /// Virtual address of the IAT slot, i.e. image base plus its RVA.
    pub iat_va: u64,
    /// From the delay-load descriptor array rather than the import directory.
    pub delay: bool,
}

fn rd32(b: &[u8], o: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(o..o + 4)?.try_into().ok()?))
}

fn rd64(b: &[u8], o: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(o..o + 8)?.try_into().ok()?))
}

/// Walk one thunk array, appending an [`Import`] per slot.
///
/// `ilt_rva` is where the *names* live and `iat_rva` where the *addresses* do.
/// They are usually two arrays with identical shape; in a bound image the
/// original-first-thunk array is absent and the IAT is read for both, which is
/// why the caller is allowed to pass the same RVA twice.
fn walk_thunks(
    pe: &Pe,
    b: &[u8],
    dll: &str,
    ilt_rva: u32,
    iat_rva: u32,
    delay: bool,
    out: &mut Vec<Import>,
) {
    let width = if pe.bitness == 64 { 8u32 } else { 4 };
    let ordinal_flag = if pe.bitness == 64 {
        1u64 << 63
    } else {
        1u64 << 31
    };
    // A thunk array is NUL-terminated; the cap is a guard against a truncated
    // or hostile image, not an expected limit (the largest real array in the
    // sample is a few thousand entries).
    for i in 0..0x4000u32 {
        let off = i * width;
        let Some(raw) = pe.at_rva(b, ilt_rva + off, width) else {
            return;
        };
        let value = if width == 8 {
            rd64(raw, 0)
        } else {
            rd32(raw, 0).map(u64::from)
        };
        let Some(value) = value else { return };
        if value == 0 {
            return;
        }
        let name = if value & ordinal_flag != 0 {
            format!("#{}", value & 0xffff)
        } else {
            // IMAGE_IMPORT_BY_NAME: a two-byte hint, then the name.
            match pe.cstr_at_rva(b, (value as u32).wrapping_add(2)) {
                Some(n) if !n.is_empty() => n,
                _ => continue,
            }
        };
        out.push(Import {
            dll: dll.to_ascii_lowercase(),
            name,
            iat_va: pe.image_base + u64::from(iat_rva + off),
            delay,
        });
    }
}

/// Every import the image declares: data directory 1, then the delay-load
/// descriptors of data directory 13.
///
/// Lenient in the same way [`crate::pe`] is: a descriptor that resolves outside
/// the file stops the walk rather than failing the run. These are shipped
/// binaries being read as a corpus.
pub fn parse_imports(pe: &Pe, b: &[u8]) -> Vec<Import> {
    let mut out = Vec::new();
    if let Some((rva, _size)) = pe.data_dir(1) {
        for i in 0..0x1000u32 {
            let Some(d) = pe.at_rva(b, rva + i * 20, 20) else {
                break;
            };
            let (Some(ilt), Some(name_rva), Some(iat)) = (rd32(d, 0), rd32(d, 12), rd32(d, 16))
            else {
                break;
            };
            if ilt == 0 && name_rva == 0 && iat == 0 {
                break;
            }
            let Some(dll) = pe.cstr_at_rva(b, name_rva) else {
                continue;
            };
            // A bound image has no original-first-thunk array; the IAT itself
            // still holds the name RVAs on disk.
            let names_from = if ilt != 0 { ilt } else { iat };
            walk_thunks(pe, b, &dll, names_from, iat, false, &mut out);
        }
    }
    if let Some((rva, _size)) = pe.data_dir(13) {
        for i in 0..0x1000u32 {
            let Some(d) = pe.at_rva(b, rva + i * 32, 32) else {
                break;
            };
            let (Some(attrs), Some(name_f), Some(iat_f), Some(int_f)) =
                (rd32(d, 0), rd32(d, 4), rd32(d, 12), rd32(d, 16))
            else {
                break;
            };
            if name_f == 0 && iat_f == 0 && int_f == 0 {
                break;
            }
            // Attribute bit 0 says the descriptor's pointers are RVAs. The
            // pre-VS2005 shape stored virtual addresses; converting by
            // subtracting the image base is what a loader does with it.
            let to_rva = |v: u32| -> Option<u32> {
                if attrs & 1 != 0 {
                    Some(v)
                } else {
                    u32::try_from(u64::from(v).checked_sub(pe.image_base)?).ok()
                }
            };
            let (Some(name_rva), Some(iat), Some(int)) =
                (to_rva(name_f), to_rva(iat_f), to_rva(int_f))
            else {
                continue;
            };
            let Some(dll) = pe.cstr_at_rva(b, name_rva) else {
                continue;
            };
            let names_from = if int != 0 { int } else { iat };
            walk_thunks(pe, b, &dll, names_from, iat, true, &mut out);
        }
    }
    out
}

/// Every RVA the export directory publishes, forwarders excluded.
///
/// A forwarder's "address" points inside the export directory at a
/// `"OTHERDLL.Func"` string rather than at code, so seeding a decode there
/// would disassemble ASCII.
pub fn export_rvas(pe: &Pe, b: &[u8]) -> Vec<u32> {
    let Some((dir_rva, dir_size)) = pe.data_dir(0) else {
        return Vec::new();
    };
    let Some(d) = pe.at_rva(b, dir_rva, 40) else {
        return Vec::new();
    };
    let (Some(count), Some(table)) = (rd32(d, 20), rd32(d, 28)) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for i in 0..count.min(0x10000) {
        let Some(raw) = pe.at_rva(b, table + i * 4, 4) else {
            break;
        };
        let Some(rva) = rd32(raw, 0) else { break };
        if rva == 0 || (rva >= dir_rva && rva < dir_rva.saturating_add(dir_size)) {
            continue;
        }
        if pe.is_exec_rva(rva) {
            out.push(rva);
        }
    }
    out
}

/// A visited-set over RVA space, one bit per byte.
///
/// A `HashSet<u32>` would hold eight million entries for `ntdll.dll` alone; the
/// bitmap is the same information in `max_rva / 8` bytes and is what makes a
/// whole-corpus descent finish in seconds rather than minutes.
#[derive(Clone, Debug)]
pub struct Bitmap {
    bits: Vec<u64>,
    len: u32,
}

impl Bitmap {
    pub fn new(len: u32) -> Self {
        Bitmap {
            bits: vec![0; (len as usize / 64) + 2],
            len,
        }
    }
    pub fn get(&self, i: u32) -> bool {
        if i >= self.len {
            return false;
        }
        self.bits[i as usize / 64] >> (i % 64) & 1 != 0
    }
    /// Sets the bit and reports whether it was already set — one lookup where
    /// a check-then-set would be two.
    pub fn set(&mut self, i: u32) -> bool {
        if i >= self.len {
            return true;
        }
        let w = &mut self.bits[i as usize / 64];
        let m = 1u64 << (i % 64);
        let was = *w & m != 0;
        *w |= m;
        was
    }
}

/// The executable bytes of an image, indexed for random access by RVA.
struct Text<'a> {
    /// `(section rva, readable length, bytes)`.
    ranges: Vec<(u32, u32, &'a [u8])>,
    decoders: Vec<Decoder<'a>>,
    image_base: u64,
}

impl<'a> Text<'a> {
    fn new(pe: &Pe, b: &'a [u8]) -> Text<'a> {
        let mut ranges = Vec::new();
        let mut decoders = Vec::new();
        for s in &pe.sections {
            if !s.exec || s.raw_size == 0 {
                continue;
            }
            let start = s.raw_ptr as usize;
            let end = (start.saturating_add(s.raw_size as usize)).min(b.len());
            if start >= end {
                continue;
            }
            let slice = &b[start..end];
            ranges.push((s.va, (end - start) as u32, slice));
            decoders.push(Decoder::with_ip(
                pe.bitness,
                slice,
                pe.image_base + u64::from(s.va),
                DecoderOptions::NONE,
            ));
        }
        Text {
            ranges,
            decoders,
            image_base: pe.image_base,
        }
    }

    fn section_of(&self, rva: u32) -> Option<usize> {
        self.ranges
            .iter()
            .position(|&(va, len, _)| rva >= va && rva < va + len)
    }

    /// Point a decoder at an RVA. `None` when the RVA is not in executable raw
    /// data — a branch into `.rdata`, or into a section's uninitialised tail.
    fn seek(&mut self, rva: u32) -> Option<&mut Decoder<'a>> {
        let i = self.section_of(rva)?;
        let (va, _, _) = self.ranges[i];
        let d = &mut self.decoders[i];
        d.set_position((rva - va) as usize).ok()?;
        d.set_ip(self.image_base + u64::from(rva));
        Some(d)
    }
}

/// A call site through an import, and how it reached it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Site {
    /// Where the calling instruction is.
    pub rva: u32,
    /// Where its `FF` opcode byte is — `rva` plus any prefixes. The key the
    /// byte scan and the anchored decode can both name; see [`Recall`].
    pub opcode_rva: u32,
    /// Index into the image's [`Import`] list.
    pub import: usize,
    /// `true` when the call went through a `jmp [__imp_Foo]` thunk rather than
    /// straight through the slot.
    pub via_thunk: bool,
}

/// One function of the image's call graph.
#[derive(Clone, Debug, Default)]
pub struct Func {
    /// Direct call and tail-jump targets, as RVAs.
    pub calls: Vec<u32>,
    /// Imports called from this function's own body.
    pub imports: Vec<usize>,
}

/// What a target address at a call site resolved to.
enum Target {
    /// Straight through an IAT slot.
    Import(usize),
    /// A direct branch to this RVA.
    Direct(u32),
    None,
}

/// Everything the anchored decode of one image found.
pub struct Scan {
    pub imports: Vec<Import>,
    /// Anchored instruction starts.
    pub anchored_instructions: u64,
    /// Instructions a linear sweep of the same bytes finds — the denominator
    /// the recall figure is taken against, exactly as §3.3a took it.
    pub linear_instructions: u64,
    /// Import call sites found in anchored code.
    pub sites: Vec<Site>,
    /// The call graph, keyed by function-start RVA.
    pub funcs: BTreeMap<u32, Func>,
    /// Exported function RVAs — the realistic "call one function" entry points.
    pub exports: Vec<u32>,
    /// Byte-scan hits per import index, parallel to `imports`. The credulous
    /// upper bound, per function, so an import with zero anchored sites can be
    /// told apart from one the descent merely never reached.
    pub scan_per_import: Vec<u64>,
    /// `mov reg, [slot]` positions per import index. The blind spot, per name.
    pub reg_load_per_import: Vec<u64>,
    /// How many of an import's byte-scan positions are the `jmp` (thunk) shape
    /// rather than the `call` shape. An import with a thunk and no anchored
    /// call site is one whose *address* is what the image uses — a vtable slot
    /// or an exception-handler pointer — rather than one nothing calls.
    pub thunk_per_import: Vec<u64>,
    pub recall: Recall,
}

/// The method's own error bars, measured rather than asserted.
#[derive(Clone, Copy, Debug, Default)]
pub struct Recall {
    /// Every byte offset in executable sections where the `FF 15`/`FF 25`
    /// shape resolves to an IAT slot, whether or not any decode reaches it.
    /// A strict superset of the anchored sites and of the true sites, since it
    /// also catches the shape occurring inside data.
    pub scan_sites: u64,
    /// How many of those the anchored descent also found.
    pub scan_sites_anchored: u64,
    /// The control. The same pipeline run against IAT slot addresses displaced
    /// clear of the real import address table: a set whose true count is zero.
    pub decoy_sites: u64,
    /// `mov reg, [IAT slot]` byte positions: the size of the third call form's
    /// blind spot, stated rather than hand-waved. Not sites — an upper bound
    /// on the sites this method cannot see.
    pub reg_load_sites: u64,
}

/// The `FF /2` and `FF /4` shapes: `call`/`jmp` through a memory operand with
/// no base and no index, which at 64 bits means RIP-relative and at 32 bits
/// means an absolute address. Everything this module counts is one of these.
fn indirect_target(pe: &Pe, inst: &Instruction) -> Option<u64> {
    if inst.op0_kind() != OpKind::Memory {
        return None;
    }
    if pe.bitness == 64 && inst.is_ip_rel_memory_operand() {
        return Some(inst.ip_rel_memory_address());
    }
    if inst.memory_base() == Register::None && inst.memory_index() == Register::None {
        return Some(inst.memory_displacement64());
    }
    None
}

/// Every `FF 15 d32` / `FF 25 d32` byte position in executable sections whose
/// displacement resolves to one of `slots`. The RVA returned is that of the
/// `FF` byte, never of a prefix in front of it.
///
/// This is the *unanchored* count and is deliberately credulous: it decodes
/// nothing, checks no reachability, and will happily match six bytes of a
/// string literal. It exists to be a denominator — the anchored count divided
/// by this is the recall figure, and the gap between them is the same gap
/// §3.3a measured between a linear sweep and a descent.
fn byte_scan(pe: &Pe, b: &[u8], slots: &HashMap<u64, usize>) -> Vec<(u32, usize)> {
    let mut out = Vec::new();
    for s in &pe.sections {
        if !s.exec || s.raw_size == 0 {
            continue;
        }
        let start = s.raw_ptr as usize;
        let end = (start.saturating_add(s.raw_size as usize)).min(b.len());
        if start + 6 > end {
            continue;
        }
        let data = &b[start..end];
        for i in 0..data.len() - 6 {
            if data[i] != 0xff || (data[i + 1] != 0x15 && data[i + 1] != 0x25) {
                continue;
            }
            let Some(disp) = rd32(data, i + 2) else {
                continue;
            };
            let here = s.va + i as u32;
            let target = if pe.bitness == 64 {
                pe.image_base
                    .wrapping_add(u64::from(here) + 6)
                    .wrapping_add(i64::from(disp as i32) as u64)
            } else {
                u64::from(disp)
            };
            if let Some(&idx) = slots.get(&target) {
                out.push((here, idx));
            }
        }
    }
    out
}

/// Every `8B /r` (`mov r32/r64, [mem]`) byte position whose no-base-no-index
/// memory operand resolves to an IAT slot: the third call form, `mov rax,
/// [__imp_Foo]` followed later by `call rax`.
///
/// This module deliberately does **not** count those as call sites — following
/// the value would need dataflow, and a `mov` is not a call. What it can do is
/// say how large the blind spot is, which is what this function is for. Every
/// position it finds is an upper bound on one uncounted call.
///
/// The instruction ends six bytes after the `8B` in both the 32-bit absolute
/// and the 64-bit RIP-relative shape (opcode, ModRM with `mod=00, rm=101`,
/// four bytes of displacement, no SIB), so a REX prefix in front changes the
/// start and not the arithmetic.
fn reg_load_scan(pe: &Pe, b: &[u8], slots: &HashMap<u64, usize>) -> Vec<(u32, usize)> {
    let mut out = Vec::new();
    for s in &pe.sections {
        if !s.exec || s.raw_size == 0 {
            continue;
        }
        let start = s.raw_ptr as usize;
        let end = (start.saturating_add(s.raw_size as usize)).min(b.len());
        if start + 6 > end {
            continue;
        }
        let data = &b[start..end];
        for i in 0..data.len() - 6 {
            if data[i] != 0x8b || data[i + 1] & 0xc7 != 0x05 {
                continue;
            }
            let Some(disp) = rd32(data, i + 2) else {
                continue;
            };
            let here = s.va + i as u32;
            let target = if pe.bitness == 64 {
                pe.image_base
                    .wrapping_add(u64::from(here) + 6)
                    .wrapping_add(i64::from(disp as i32) as u64)
            } else {
                u64::from(disp)
            };
            if let Some(&idx) = slots.get(&target) {
                out.push((here, idx));
            }
        }
    }
    out
}

/// Locate the import thunks: a `jmp [__imp_Foo]` standing alone, which the
/// linker emits so that ordinary code can `call` a normal-looking address.
///
/// Found by byte scan rather than by decode on purpose — a thunk block is only
/// reachable through the calls that target it, so a descent would find each
/// thunk *after* it needed the map, and a call to a not-yet-seen thunk would go
/// unattributed. The map is built first and consulted during the descent.
fn thunk_map(pe: &Pe, b: &[u8], slots: &HashMap<u64, usize>) -> HashMap<u32, usize> {
    let mut out = HashMap::new();
    for (rva, idx) in byte_scan(pe, b, slots) {
        // Only the `jmp` form is a thunk; `FF 15` is a call.
        if pe.at_rva(b, rva, 2).map(|r| r[1]) != Some(0x25) {
            continue;
        }
        out.insert(rva, idx);
        // A caller branches to the *instruction*, which starts one byte earlier
        // when the assembler emitted a redundant REX prefix. Registering only
        // the `FF` position would leave every such thunk's callers
        // unattributed.
        if rva > 0
            && pe
                .at_rva(b, rva - 1, 1)
                .is_some_and(|r| (0x40..=0x4f).contains(&r[0]))
        {
            out.insert(rva - 1, idx);
        }
    }
    out
}

/// Resolve one instruction's call/branch target to an import, a direct RVA, or
/// nothing.
fn classify(
    pe: &Pe,
    inst: &Instruction,
    slots: &HashMap<u64, usize>,
    thunks: &HashMap<u32, usize>,
) -> Target {
    match inst.flow_control() {
        FlowControl::IndirectCall | FlowControl::IndirectBranch => {
            match indirect_target(pe, inst).and_then(|t| slots.get(&t)) {
                Some(&i) => Target::Import(i),
                None => Target::None,
            }
        }
        FlowControl::Call | FlowControl::UnconditionalBranch | FlowControl::ConditionalBranch => {
            if !matches!(
                inst.op0_kind(),
                OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64
            ) {
                return Target::None;
            }
            let Some(rva) = inst.near_branch_target().checked_sub(pe.image_base) else {
                return Target::None;
            };
            let Ok(rva) = u32::try_from(rva) else {
                return Target::None;
            };
            match thunks.get(&rva) {
                Some(&i) => Target::Import(i),
                None => Target::Direct(rva),
            }
        }
        _ => Target::None,
    }
}

/// Should a decode chain stop after this instruction?
fn terminates(inst: &Instruction) -> bool {
    match inst.flow_control() {
        FlowControl::Return
        | FlowControl::UnconditionalBranch
        | FlowControl::IndirectBranch
        | FlowControl::Exception => true,
        // `int3` is inter-function padding in every MSVC image; walking into it
        // walks into whatever the linker put next.
        FlowControl::Interrupt => inst.code() == iced_x86::Code::Int3,
        _ => false,
    }
}

/// Anchored recursive descent over one image.
///
/// Seeds are everything the linker published — the export directory, the entry
/// point, and on x64 every `.pdata` function start. Nothing is assumed to be
/// code because it sits next to code, which is the entire difference between
/// this and the sweep that over-counted `BOUND` 32x.
pub fn scan(pe: &Pe, b: &[u8]) -> Scan {
    let imports = parse_imports(pe, b);
    let mut slots: HashMap<u64, usize> = HashMap::new();
    for (i, imp) in imports.iter().enumerate() {
        // First writer wins: two descriptors naming the same slot would be a
        // malformed image, and picking either is better than counting twice.
        slots.entry(imp.iat_va).or_insert(i);
    }
    let thunks = thunk_map(pe, b, &slots);

    let exports = export_rvas(pe, b);
    let mut seeds: Vec<u32> = exports.clone();
    if pe.entry_point != 0 && pe.is_exec_rva(pe.entry_point) {
        seeds.push(pe.entry_point);
    }
    let pdata: Vec<u32> = pe::pdata_functions(pe, b)
        .into_iter()
        .map(|(begin, _)| begin)
        .filter(|&r| pe.is_exec_rva(r))
        .collect();
    seeds.extend_from_slice(&pdata);

    let mut text = Text::new(pe, b);
    let mut visited = Bitmap::new(pe.max_rva() + 16);
    let mut anchored_instructions = 0u64;
    let mut sites = Vec::new();
    // Two different sets, and conflating them is a bug that cost a whole
    // measurement once. `reached` is every address the descent has queued —
    // basic-block heads included — and exists only to stop it walking the same
    // bytes twice. `fn_heads` is every address something *calls*, which is the
    // only sound notion of "a function" available without symbols. Seeding the
    // call graph from `reached` makes every conditional-branch target a
    // function, which on an image with no `.pdata` truncates each real function
    // at its first branch and turns its internal control flow into call edges.
    let mut reached: HashSet<u32> = seeds.iter().copied().collect();
    let mut fn_heads: HashSet<u32> = seeds.iter().copied().collect();
    let mut work: Vec<u32> = seeds.clone();
    let mut inst = Instruction::default();

    while let Some(seed) = work.pop() {
        let mut rva = seed;
        loop {
            if visited.get(rva) {
                break;
            }
            let Some(d) = text.seek(rva) else { break };
            if !d.can_decode() {
                break;
            }
            d.decode_out(&mut inst);
            if inst.is_invalid() {
                break;
            }
            visited.set(rva);
            anchored_instructions += 1;
            match classify(pe, &inst, &slots, &thunks) {
                Target::Import(i) => {
                    let indirect = matches!(
                        inst.flow_control(),
                        FlowControl::IndirectCall | FlowControl::IndirectBranch
                    );
                    sites.push(Site {
                        rva,
                        // `FF /2 d32` and `FF /4 d32` are six bytes of opcode,
                        // ModRM and displacement, however many prefixes precede
                        // them. For a thunk-form site (a `call rel32`) this is
                        // not an `FF` position and is never compared.
                        opcode_rva: rva + inst.len() as u32 - 6,
                        import: i,
                        via_thunk: !indirect,
                    });
                }
                Target::Direct(t) => {
                    if pe.is_exec_rva(t) {
                        if inst.flow_control() == FlowControl::Call {
                            fn_heads.insert(t);
                        }
                        if reached.insert(t) {
                            work.push(t);
                        }
                    }
                }
                Target::None => {}
            }
            if terminates(&inst) {
                break;
            }
            rva = rva.wrapping_add(inst.len() as u32);
        }
    }

    // The call graph. Function starts are every seed plus every direct call
    // target the descent found; bodies are bounded by `.pdata` where it exists
    // and by the next function start where it does not.
    let extents: HashMap<u32, u32> = pe::pdata_functions(pe, b).into_iter().collect();
    let fn_starts: Vec<u32> = {
        let mut v: Vec<u32> = fn_heads.iter().copied().collect();
        v.sort_unstable();
        v
    };
    let mut funcs = BTreeMap::new();
    for (i, &start) in fn_starts.iter().enumerate() {
        let bound = extents
            .get(&start)
            .copied()
            .or_else(|| fn_starts.get(i + 1).copied())
            .unwrap_or(u32::MAX);
        funcs.insert(
            start,
            walk_function(pe, &mut text, start, bound, &slots, &thunks, &fn_starts),
        );
    }

    // Recall, and the control.
    let scan_hits = byte_scan(pe, b, &slots);
    // Compared on the position of the `FF` opcode byte, which both sides can
    // name. MSVC emits *both* `FF 15 d32` and a redundantly REX.W-prefixed
    // `48 FF 15 d32` for the same call, and comparing instruction starts
    // instead scored the REX-prefixed majority — 1,551 of `notepad.exe`'s
    // 1,575 direct sites — as "the byte scan found it, the anchored decode did
    // not", which is a 1.49% recall figure that is entirely an artefact.
    let anchored_keys: HashSet<u32> = sites
        .iter()
        .filter(|s| !s.via_thunk)
        .map(|s| s.opcode_rva)
        .collect();
    let scan_sites_anchored = scan_hits
        .iter()
        .filter(|(rva, _)| anchored_keys.contains(rva))
        .count() as u64;
    // The control re-walks only instructions the descent already accepted, so
    // it runs through the same pipeline and not a wider one.
    let decoy = decoy_slots(&imports);
    let decoy_sites = decoy_hits(&visited, pe, &mut text, &mut inst, &decoy) as u64;

    let mut linear_instructions = 0u64;
    for (ip, data) in pe.exec_ranges(b) {
        let mut d = Decoder::with_ip(pe.bitness, data, ip, DecoderOptions::NONE);
        let mut scratch = Instruction::default();
        while d.can_decode() {
            d.decode_out(&mut scratch);
            linear_instructions += 1;
        }
    }

    let reg_loads = reg_load_scan(pe, b, &slots);
    let mut scan_per_import = vec![0u64; imports.len()];
    for &(_, i) in &scan_hits {
        scan_per_import[i] += 1;
    }
    let mut reg_load_per_import = vec![0u64; imports.len()];
    for &(_, i) in &reg_loads {
        reg_load_per_import[i] += 1;
    }
    let mut thunk_per_import = vec![0u64; imports.len()];
    for &(rva, i) in &scan_hits {
        if pe.at_rva(b, rva, 2).map(|r| r[1]) == Some(0x25) {
            thunk_per_import[i] += 1;
        }
    }

    Scan {
        imports,
        anchored_instructions,
        linear_instructions,
        sites,
        funcs,
        exports,
        scan_per_import,
        reg_load_per_import,
        thunk_per_import,
        recall: Recall {
            scan_sites: scan_hits.len() as u64,
            scan_sites_anchored,
            decoy_sites,
            reg_load_sites: reg_loads.len() as u64,
        },
    }
}

/// The control set: every real IAT slot address displaced clear of the import
/// address table, so that no decoy can collide with a real slot.
///
/// The displacement is one megabyte, which is larger than any IAT in the sample
/// and larger than the gap between the IAT and anything a call would legally
/// target. A site reported against this set is a site the pipeline invented.
fn decoy_slots(imports: &[Import]) -> HashMap<u64, usize> {
    imports
        .iter()
        .enumerate()
        .map(|(i, imp)| (imp.iat_va.wrapping_add(0x10_0000), i))
        .collect()
}

/// Re-decode exactly the instructions the anchored descent accepted and count
/// the ones whose indirect target lands in `decoy`.
fn decoy_hits(
    visited: &Bitmap,
    pe: &Pe,
    text: &mut Text<'_>,
    inst: &mut Instruction,
    decoy: &HashMap<u64, usize>,
) -> usize {
    let mut out = 0usize;
    let ranges: Vec<(u32, u32)> = text.ranges.iter().map(|&(va, len, _)| (va, len)).collect();
    for (va, len) in ranges {
        for rva in va..va + len {
            if !visited.get(rva) {
                continue;
            }
            let Some(d) = text.seek(rva) else { continue };
            if !d.can_decode() {
                continue;
            }
            d.decode_out(inst);
            if inst.is_invalid() {
                continue;
            }
            if !matches!(
                inst.flow_control(),
                FlowControl::IndirectCall | FlowControl::IndirectBranch
            ) {
                continue;
            }
            if indirect_target(pe, inst).is_some_and(|t| decoy.contains_key(&t)) {
                out += 1;
            }
        }
    }
    out
}

/// Walk one function body, bounded, collecting its call edges and its imports.
///
/// Bounded descent, not a linear sweep of the extent: a `.pdata` extent runs to
/// the end of the jump tables that follow the function, and X2 measured what
/// sweeping those costs.
#[allow(clippy::too_many_arguments)]
fn walk_function(
    pe: &Pe,
    text: &mut Text<'_>,
    start: u32,
    bound: u32,
    slots: &HashMap<u64, usize>,
    thunks: &HashMap<u32, usize>,
    fn_starts: &[u32],
) -> Func {
    let mut f = Func::default();
    let mut seen: HashSet<u32> = HashSet::new();
    let mut work = vec![start];
    let mut inst = Instruction::default();
    while let Some(seed) = work.pop() {
        let mut rva = seed;
        loop {
            if rva < start || rva >= bound || !seen.insert(rva) {
                break;
            }
            let Some(d) = text.seek(rva) else { break };
            if !d.can_decode() {
                break;
            }
            d.decode_out(&mut inst);
            if inst.is_invalid() {
                break;
            }
            match classify(pe, &inst, slots, thunks) {
                Target::Import(i) => {
                    if !f.imports.contains(&i) {
                        f.imports.push(i);
                    }
                }
                Target::Direct(t) => {
                    let is_call = inst.flow_control() == FlowControl::Call;
                    let leaves = t < start || t >= bound;
                    let is_known_fn = fn_starts.binary_search(&t).is_ok();
                    if is_call || (leaves && is_known_fn) {
                        if !f.calls.contains(&t) {
                            f.calls.push(t);
                        }
                    } else if !leaves {
                        work.push(t);
                    }
                }
                Target::None => {}
            }
            if terminates(&inst) {
                break;
            }
            rva = rva.wrapping_add(inst.len() as u32);
        }
    }
    f
}

/// Distinct imports reachable from `entry` at call depth 0, ≤1, ≤2, ≤3 — the
/// question breadth cannot answer.
///
/// Depth 0 is the entry function's own body: what it calls itself. Depth *n*
/// adds everything a function *n* direct calls away calls. `budget` caps the
/// number of functions expanded so one pathological entry point cannot dominate
/// a corpus run; a capped walk is reported rather than silently truncated.
pub fn depth_profile(
    funcs: &BTreeMap<u32, Func>,
    entry: u32,
    max_depth: usize,
    budget: usize,
) -> (Vec<Vec<usize>>, Walk) {
    let mut per_depth: Vec<Vec<usize>> = vec![Vec::new(); max_depth + 1];
    let mut seen_fn: HashSet<u32> = HashSet::new();
    let mut seen_imp: HashSet<usize> = HashSet::new();
    let mut frontier = vec![entry];
    seen_fn.insert(entry);
    let mut walk = Walk::default();
    let mut expanded = 0usize;
    let mut capped = false;
    for bucket in per_depth.iter_mut() {
        let mut next = Vec::new();
        for rva in frontier {
            let Some(f) = funcs.get(&rva) else {
                // A call edge to an address the graph has no body for. Counted
                // rather than shrugged at: it is the only way the depth figure
                // could be quietly too small.
                walk.dangling += 1;
                continue;
            };
            walk.functions += 1;
            expanded += 1;
            if expanded > budget {
                capped = true;
                break;
            }
            for &i in &f.imports {
                if seen_imp.insert(i) {
                    bucket.push(i);
                }
            }
            for &c in &f.calls {
                if seen_fn.insert(c) {
                    next.push(c);
                }
            }
        }
        if capped {
            break;
        }
        frontier = next;
    }
    walk.capped = capped;
    (per_depth, walk)
}

/// What one depth walk cost and how complete it was.
#[derive(Clone, Copy, Debug, Default)]
pub struct Walk {
    /// Function bodies expanded.
    pub functions: u64,
    /// Call edges the graph had no body for.
    pub dangling: u64,
    /// The walk hit its budget and is a floor rather than a total.
    pub capped: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A PE32+ image built field by field, with room for an import directory,
    /// an export directory and a `.text` the tests fill with real encodings.
    ///
    /// Separate from `pe.rs`'s builder on purpose: that one exists to move one
    /// header field at a time, this one exists to lay out four cross-
    /// referencing tables, and merging them would make both harder to read.
    struct Img {
        bitness: u32,
        base: u64,
        text: Vec<u8>,
        rdata: Vec<u8>,
        entry: u32,
        dirs: [(u32, u32); 16],
    }

    const TEXT_RVA: u32 = 0x1000;
    const RDATA_RVA: u32 = 0x4000;
    const TEXT_OFF: usize = 0x400;
    const RDATA_OFF: usize = 0x2400;

    impl Img {
        fn new(bitness: u32) -> Img {
            Img {
                bitness,
                base: if bitness == 64 {
                    0x1_4000_0000
                } else {
                    0x1000_0000
                },
                text: Vec::new(),
                rdata: Vec::new(),
                entry: 0,
                dirs: [(0, 0); 16],
            }
        }

        /// Append to `.rdata`, returning the RVA of what was appended.
        fn put(&mut self, bytes: &[u8]) -> u32 {
            while !self.rdata.len().is_multiple_of(8) {
                self.rdata.push(0);
            }
            let rva = RDATA_RVA + self.rdata.len() as u32;
            self.rdata.extend_from_slice(bytes);
            rva
        }

        fn build(&self) -> Vec<u8> {
            let magic: u16 = if self.bitness == 64 { 0x20b } else { 0x10b };
            let machine: u16 = if self.bitness == 64 { 0x8664 } else { 0x14c };
            let opt_size: usize = if self.bitness == 64 {
                112 + 128
            } else {
                96 + 128
            };
            let pe_off = 0x80usize;
            let coff = pe_off + 4;
            let opt = coff + 20;
            let sec_off = opt + opt_size;
            let mut b = vec![0u8; TEXT_OFF];
            b[0] = b'M';
            b[1] = b'Z';
            b[0x3c..0x40].copy_from_slice(&(pe_off as u32).to_le_bytes());
            b[pe_off..pe_off + 4].copy_from_slice(b"PE\0\0");
            b[coff..coff + 2].copy_from_slice(&machine.to_le_bytes());
            b[coff + 2..coff + 4].copy_from_slice(&2u16.to_le_bytes());
            b[coff + 16..coff + 18].copy_from_slice(&(opt_size as u16).to_le_bytes());
            b[opt..opt + 2].copy_from_slice(&magic.to_le_bytes());
            b[opt + 16..opt + 20].copy_from_slice(&self.entry.to_le_bytes());
            let dd_off = if self.bitness == 64 {
                b[opt + 24..opt + 32].copy_from_slice(&self.base.to_le_bytes());
                opt + 112
            } else {
                b[opt + 28..opt + 32].copy_from_slice(&(self.base as u32).to_le_bytes());
                opt + 96
            };
            b[dd_off - 4..dd_off].copy_from_slice(&16u32.to_le_bytes());
            for (i, (rva, size)) in self.dirs.iter().enumerate() {
                let e = dd_off + i * 8;
                b[e..e + 4].copy_from_slice(&rva.to_le_bytes());
                b[e + 4..e + 8].copy_from_slice(&size.to_le_bytes());
            }
            let mut sec = |i: usize, name: &str, va: u32, sz: u32, off: u32, exec: bool| {
                let o = sec_off + i * 40;
                let n = name.as_bytes();
                b[o..o + n.len()].copy_from_slice(n);
                b[o + 8..o + 12].copy_from_slice(&sz.to_le_bytes());
                b[o + 12..o + 16].copy_from_slice(&va.to_le_bytes());
                b[o + 16..o + 20].copy_from_slice(&sz.to_le_bytes());
                b[o + 20..o + 24].copy_from_slice(&off.to_le_bytes());
                let ch: u32 = if exec { 0x2000_0000 } else { 0x4000_0000 };
                b[o + 36..o + 40].copy_from_slice(&ch.to_le_bytes());
            };
            sec(0, ".text", TEXT_RVA, 0x2000, TEXT_OFF as u32, true);
            sec(1, ".rdata", RDATA_RVA, 0x2000, RDATA_OFF as u32, false);
            b.resize(TEXT_OFF, 0);
            let mut text = self.text.clone();
            text.resize(0x2000, 0xcc);
            b.extend_from_slice(&text);
            assert_eq!(b.len(), RDATA_OFF);
            let mut rdata = self.rdata.clone();
            rdata.resize(0x2000, 0);
            b.extend_from_slice(&rdata);
            b
        }
    }

    /// `IMAGE_IMPORT_BY_NAME`: hint then name then NUL.
    fn by_name(name: &str) -> Vec<u8> {
        let mut v = vec![0u8, 0];
        v.extend_from_slice(name.as_bytes());
        v.push(0);
        v
    }

    fn cstr(s: &str) -> Vec<u8> {
        let mut v = s.as_bytes().to_vec();
        v.push(0);
        v
    }

    /// Build a 64-bit image importing `names` from `dll`, and hand back the
    /// image plus the RVA of the first IAT slot.
    fn image_with_imports(names: &[&str]) -> (Img, u32) {
        let mut img = Img::new(64);
        let dll = img.put(&cstr("KERNEL32.dll"));
        let name_rvas: Vec<u32> = names.iter().map(|n| img.put(&by_name(n))).collect();
        // The ILT and the IAT: two identical arrays of name RVAs, NUL
        // terminated, exactly as a linker emits them.
        let mut ilt = Vec::new();
        for r in &name_rvas {
            ilt.extend_from_slice(&(u64::from(*r)).to_le_bytes());
        }
        ilt.extend_from_slice(&0u64.to_le_bytes());
        let ilt_rva = img.put(&ilt);
        let iat_rva = img.put(&ilt);
        let mut desc = Vec::new();
        desc.extend_from_slice(&ilt_rva.to_le_bytes());
        desc.extend_from_slice(&0u32.to_le_bytes());
        desc.extend_from_slice(&0u32.to_le_bytes());
        desc.extend_from_slice(&dll.to_le_bytes());
        desc.extend_from_slice(&iat_rva.to_le_bytes());
        desc.extend_from_slice(&[0u8; 20]);
        let desc_rva = img.put(&desc);
        img.dirs[1] = (desc_rva, 40);
        (img, iat_rva)
    }

    /// `call qword ptr [rip+disp]` at `at`, targeting `slot`.
    fn call_iat(at: u32, slot_rva: u32) -> Vec<u8> {
        let disp = (slot_rva as i64 - (at as i64 + 6)) as i32;
        let mut v = vec![0xffu8, 0x15];
        v.extend_from_slice(&disp.to_le_bytes());
        v
    }

    /// `jmp qword ptr [rip+disp]` — the thunk shape.
    fn jmp_iat(at: u32, slot_rva: u32) -> Vec<u8> {
        let disp = (slot_rva as i64 - (at as i64 + 6)) as i32;
        let mut v = vec![0xffu8, 0x25];
        v.extend_from_slice(&disp.to_le_bytes());
        v
    }

    /// `call rel32` from `at` to `to`.
    fn call_rel(at: u32, to: u32) -> Vec<u8> {
        let disp = (to as i64 - (at as i64 + 5)) as i32;
        let mut v = vec![0xe8u8];
        v.extend_from_slice(&disp.to_le_bytes());
        v
    }

    fn export_dir(img: &mut Img, rvas: &[u32]) {
        let mut table = Vec::new();
        for r in rvas {
            table.extend_from_slice(&r.to_le_bytes());
        }
        let table_rva = img.put(&table);
        let mut dir = vec![0u8; 40];
        dir[20..24].copy_from_slice(&(rvas.len() as u32).to_le_bytes());
        dir[28..32].copy_from_slice(&table_rva.to_le_bytes());
        let dir_rva = img.put(&dir);
        img.dirs[0] = (dir_rva, 40);
    }

    #[test]
    fn the_import_directory_yields_names_and_slot_addresses() {
        let (img, iat) = image_with_imports(&["HeapAlloc", "GetLastError"]);
        let buf = img.build();
        let pe = pe::parse_pe(&buf).expect("the fixture must parse");
        let imports = parse_imports(&pe, &buf);
        assert_eq!(imports.len(), 2);
        assert_eq!(imports[0].name, "HeapAlloc");
        assert_eq!(imports[0].dll, "kernel32.dll");
        assert_eq!(imports[0].iat_va, pe.image_base + u64::from(iat));
        assert_eq!(imports[1].name, "GetLastError");
        assert_eq!(imports[1].iat_va, pe.image_base + u64::from(iat) + 8);
        assert!(!imports[0].delay);
    }

    /// An ordinal import has no name at all, and dropping it would silently
    /// shrink the denominator of any "how much of the table do we cover" claim.
    #[test]
    fn an_ordinal_import_is_kept_under_its_ordinal() {
        let mut img = Img::new(64);
        let dll = img.put(&cstr("ws2_32.dll"));
        let mut ilt = Vec::new();
        ilt.extend_from_slice(&((1u64 << 63) | 115).to_le_bytes());
        ilt.extend_from_slice(&0u64.to_le_bytes());
        let ilt_rva = img.put(&ilt);
        let iat_rva = img.put(&ilt);
        let mut desc = Vec::new();
        desc.extend_from_slice(&ilt_rva.to_le_bytes());
        desc.extend_from_slice(&0u32.to_le_bytes());
        desc.extend_from_slice(&0u32.to_le_bytes());
        desc.extend_from_slice(&dll.to_le_bytes());
        desc.extend_from_slice(&iat_rva.to_le_bytes());
        desc.extend_from_slice(&[0u8; 20]);
        let desc_rva = img.put(&desc);
        img.dirs[1] = (desc_rva, 40);
        let buf = img.build();
        let pe = pe::parse_pe(&buf).unwrap();
        let imports = parse_imports(&pe, &buf);
        assert_eq!(imports.len(), 1);
        assert_eq!(imports[0].name, "#115");
    }

    #[test]
    fn a_direct_indirect_call_through_a_slot_is_attributed_to_its_import() {
        let (mut img, iat) = image_with_imports(&["HeapAlloc", "GetLastError"]);
        // One exported function: call [HeapAlloc]; ret.
        let f = TEXT_RVA;
        img.text = call_iat(f, iat);
        img.text.push(0xc3);
        export_dir(&mut img, &[f]);
        let buf = img.build();
        let pe = pe::parse_pe(&buf).unwrap();
        let s = scan(&pe, &buf);
        assert_eq!(s.sites.len(), 1);
        assert_eq!(s.imports[s.sites[0].import].name, "HeapAlloc");
        assert!(!s.sites[0].via_thunk);
    }

    /// The form that would be missed entirely by counting only form 1: the
    /// linker's `jmp [__imp_Foo]` thunk, with ordinary code calling the thunk.
    #[test]
    fn a_call_to_an_import_thunk_is_attributed_to_the_import() {
        let (mut img, iat) = image_with_imports(&["HeapAlloc", "GetLastError"]);
        let f = TEXT_RVA;
        let thunk = TEXT_RVA + 0x100;
        img.text = call_rel(f, thunk);
        img.text.push(0xc3);
        img.text.resize((thunk - TEXT_RVA) as usize, 0xcc);
        img.text.extend_from_slice(&jmp_iat(thunk, iat + 8));
        export_dir(&mut img, &[f]);
        let buf = img.build();
        let pe = pe::parse_pe(&buf).unwrap();
        let s = scan(&pe, &buf);
        let named: Vec<&str> = s
            .sites
            .iter()
            .map(|st| s.imports[st.import].name.as_str())
            .collect();
        assert!(
            named.contains(&"GetLastError"),
            "the call went through a thunk and must still be attributed: {named:?}"
        );
        assert!(s.sites.iter().any(|st| st.via_thunk));
    }

    /// The `BOUND` lesson, in this module's terms: the six bytes of a `call
    /// [rip+d]` sitting in a jump table are not a call site. The byte scan
    /// finds them; the anchored descent must not.
    #[test]
    fn an_iat_call_shape_that_no_decode_reaches_is_not_an_anchored_site() {
        let (mut img, iat) = image_with_imports(&["HeapAlloc", "GetLastError"]);
        let f = TEXT_RVA;
        // The exported function returns immediately. The `call [HeapAlloc]`
        // encoding is planted well past it, unreferenced.
        img.text = vec![0xc3];
        let plant = TEXT_RVA + 0x200;
        img.text.resize((plant - TEXT_RVA) as usize, 0x00);
        img.text.extend_from_slice(&call_iat(plant, iat));
        export_dir(&mut img, &[f]);
        let buf = img.build();
        let pe = pe::parse_pe(&buf).unwrap();
        let s = scan(&pe, &buf);
        assert_eq!(s.sites.len(), 0, "nothing reaches the planted encoding");
        assert_eq!(
            s.recall.scan_sites, 1,
            "the credulous byte scan must still see it — that gap is the recall figure"
        );
        assert_eq!(s.recall.scan_sites_anchored, 0);
    }

    /// The bug this test exists for: MSVC emits a redundant `REX.W` in front of
    /// most of its IAT calls, so the instruction starts one byte before the
    /// `FF`. Keying the recall comparison on the instruction start scored
    /// 1,551 of `notepad.exe`'s 1,575 real sites as "the byte scan found it,
    /// the anchored decode did not" — a 1.49% recall figure that was entirely
    /// an artefact of the comparison, and exactly the kind of number this
    /// project has twice ranked work by.
    #[test]
    fn a_rex_prefixed_iat_call_is_found_by_both_the_decode_and_the_byte_scan() {
        let (mut img, iat) = image_with_imports(&["HeapAlloc"]);
        let f = TEXT_RVA;
        let mut t = vec![0x48u8];
        t.extend_from_slice(&call_iat(f + 1, iat));
        t.push(0xc3);
        img.text = t;
        export_dir(&mut img, &[f]);
        let buf = img.build();
        let pe = pe::parse_pe(&buf).unwrap();
        let s = scan(&pe, &buf);
        assert_eq!(s.sites.len(), 1);
        assert_eq!(s.sites[0].rva, f);
        assert_eq!(s.sites[0].opcode_rva, f + 1);
        assert_eq!(s.recall.scan_sites, 1);
        assert_eq!(
            s.recall.scan_sites_anchored, 1,
            "the two halves of the recall figure must name the same byte"
        );
    }

    /// The same prefix on the *thunk*: callers branch to the REX byte, so a
    /// thunk map keyed only on the `FF` position loses every one of them.
    #[test]
    fn a_rex_prefixed_thunk_is_still_reachable_by_its_callers() {
        let (mut img, iat) = image_with_imports(&["HeapAlloc"]);
        let f = TEXT_RVA;
        let thunk = TEXT_RVA + 0x100;
        img.text = call_rel(f, thunk);
        img.text.push(0xc3);
        img.text.resize((thunk - TEXT_RVA) as usize, 0xcc);
        img.text.push(0x48);
        img.text.extend_from_slice(&jmp_iat(thunk + 1, iat));
        export_dir(&mut img, &[f]);
        let buf = img.build();
        let pe = pe::parse_pe(&buf).unwrap();
        let s = scan(&pe, &buf);
        assert!(
            s.sites.iter().any(|st| st.via_thunk),
            "the call to the REX-prefixed thunk must be attributed"
        );
    }

    /// The control must report zero on an image that has real sites, or it is
    /// not a control.
    #[test]
    fn the_decoy_iat_reports_no_sites_even_when_the_real_one_reports_some() {
        let (mut img, iat) = image_with_imports(&["HeapAlloc"]);
        let f = TEXT_RVA;
        img.text = call_iat(f, iat);
        img.text.push(0xc3);
        export_dir(&mut img, &[f]);
        let buf = img.build();
        let pe = pe::parse_pe(&buf).unwrap();
        let s = scan(&pe, &buf);
        assert_eq!(s.sites.len(), 1);
        assert_eq!(s.recall.decoy_sites, 0);
    }

    #[test]
    fn the_call_graph_reports_imports_by_depth() {
        let (mut img, iat) = image_with_imports(&["HeapAlloc", "GetLastError"]);
        // f0: call f1; call [HeapAlloc]; ret.   f1: call [GetLastError]; ret.
        let f0 = TEXT_RVA;
        let f1 = TEXT_RVA + 0x80;
        let mut t = call_rel(f0, f1);
        t.extend_from_slice(&call_iat(f0 + 5, iat));
        t.push(0xc3);
        t.resize((f1 - TEXT_RVA) as usize, 0xcc);
        t.extend_from_slice(&call_iat(f1, iat + 8));
        t.push(0xc3);
        img.text = t;
        export_dir(&mut img, &[f0]);
        let buf = img.build();
        let pe = pe::parse_pe(&buf).unwrap();
        let s = scan(&pe, &buf);
        let (per_depth, walk) = depth_profile(&s.funcs, f0, 3, 1000);
        assert!(!walk.capped);
        assert_eq!(walk.dangling, 0, "every call edge must have a body");
        assert_eq!(walk.functions, 2);
        let at = |d: usize| -> Vec<&str> {
            per_depth[d]
                .iter()
                .map(|&i| s.imports[i].name.as_str())
                .collect()
        };
        assert_eq!(at(0), vec!["HeapAlloc"]);
        assert_eq!(at(1), vec!["GetLastError"]);
        assert!(at(2).is_empty());
    }

    /// The defect this test exists for: a conditional branch inside a function
    /// is not a function. Seeding the call graph from every address the descent
    /// queued made each branch target a graph node, which on a 32-bit image —
    /// no `.pdata`, so a function's extent is "up to the next known function"
    /// — truncated every real function at its first branch and re-labelled its
    /// own internal control flow as call edges. The depth measurement is built
    /// on this graph, so the whole of it was wrong for the 32-bit half.
    ///
    /// Built as a 32-bit image on purpose, because that is the width where the
    /// bug is visible: `f` jumps forward over a few bytes and *then* calls the
    /// import, so a graph that stopped at the branch target would report zero
    /// imports at depth 0.
    #[test]
    fn a_branch_target_inside_a_function_is_not_a_function() {
        let mut img = Img::new(32);
        let dll = img.put(&cstr("KERNEL32.dll"));
        let n = img.put(&by_name("HeapAlloc"));
        let mut ilt = Vec::new();
        ilt.extend_from_slice(&n.to_le_bytes());
        ilt.extend_from_slice(&0u32.to_le_bytes());
        let ilt_rva = img.put(&ilt);
        let iat_rva = img.put(&ilt);
        let mut desc = Vec::new();
        desc.extend_from_slice(&ilt_rva.to_le_bytes());
        desc.extend_from_slice(&0u32.to_le_bytes());
        desc.extend_from_slice(&0u32.to_le_bytes());
        desc.extend_from_slice(&dll.to_le_bytes());
        desc.extend_from_slice(&iat_rva.to_le_bytes());
        desc.extend_from_slice(&[0u8; 20]);
        let desc_rva = img.put(&desc);
        img.dirs[1] = (desc_rva, 40);

        let f = TEXT_RVA;
        // jmp +2 ; int3 int3 ; call [HeapAlloc] ; ret
        let mut t = vec![0xebu8, 0x02, 0xcc, 0xcc, 0xff, 0x15];
        t.extend_from_slice(&(img.base as u32 + iat_rva).to_le_bytes());
        t.push(0xc3);
        img.text = t;
        export_dir(&mut img, &[f]);
        let buf = img.build();
        let pe = pe::parse_pe(&buf).unwrap();
        let s = scan(&pe, &buf);
        assert_eq!(s.sites.len(), 1, "the descent must reach the call");
        assert_eq!(
            s.funcs.len(),
            1,
            "one exported function and one branch target is one function, not two"
        );
        let (per_depth, _) = depth_profile(&s.funcs, f, 3, 1000);
        assert_eq!(
            per_depth[0].len(),
            1,
            "the import is called by `f` itself, at depth 0, not by a phantom callee"
        );
    }

    #[test]
    fn a_32_bit_absolute_indirect_call_is_attributed() {
        // The 32-bit shape is `call dword ptr [abs32]`, not RIP-relative, and
        // getting only the 64-bit form right would silently zero the whole
        // SysWOW64 half of the sample.
        let mut img = Img::new(32);
        let dll = img.put(&cstr("KERNEL32.dll"));
        let n = img.put(&by_name("HeapAlloc"));
        let mut ilt = Vec::new();
        ilt.extend_from_slice(&n.to_le_bytes());
        ilt.extend_from_slice(&0u32.to_le_bytes());
        let ilt_rva = img.put(&ilt);
        let iat_rva = img.put(&ilt);
        let mut desc = Vec::new();
        desc.extend_from_slice(&ilt_rva.to_le_bytes());
        desc.extend_from_slice(&0u32.to_le_bytes());
        desc.extend_from_slice(&0u32.to_le_bytes());
        desc.extend_from_slice(&dll.to_le_bytes());
        desc.extend_from_slice(&iat_rva.to_le_bytes());
        desc.extend_from_slice(&[0u8; 20]);
        let desc_rva = img.put(&desc);
        img.dirs[1] = (desc_rva, 40);
        let f = TEXT_RVA;
        let target = img.base as u32 + iat_rva;
        let mut t = vec![0xffu8, 0x15];
        t.extend_from_slice(&target.to_le_bytes());
        t.push(0xc3);
        img.text = t;
        export_dir(&mut img, &[f]);
        let buf = img.build();
        let pe = pe::parse_pe(&buf).unwrap();
        assert_eq!(pe.bitness, 32);
        let s = scan(&pe, &buf);
        assert_eq!(s.sites.len(), 1);
        assert_eq!(s.imports[s.sites[0].import].name, "HeapAlloc");
    }

    #[test]
    fn a_delay_loaded_import_is_found_and_marked() {
        let mut img = Img::new(64);
        let dll = img.put(&cstr("ole32.dll"));
        let n = img.put(&by_name("CoInitialize"));
        let mut arr = Vec::new();
        arr.extend_from_slice(&(u64::from(n)).to_le_bytes());
        arr.extend_from_slice(&0u64.to_le_bytes());
        let int_rva = img.put(&arr);
        let iat_rva = img.put(&arr);
        let mut d = vec![0u8; 32];
        d[0..4].copy_from_slice(&1u32.to_le_bytes()); // attributes: RVAs
        d[4..8].copy_from_slice(&dll.to_le_bytes());
        d[12..16].copy_from_slice(&iat_rva.to_le_bytes());
        d[16..20].copy_from_slice(&int_rva.to_le_bytes());
        let d_rva = img.put(&d);
        img.dirs[13] = (d_rva, 64);
        let buf = img.build();
        let pe = pe::parse_pe(&buf).unwrap();
        let imports = parse_imports(&pe, &buf);
        assert_eq!(imports.len(), 1);
        assert_eq!(imports[0].name, "CoInitialize");
        assert!(imports[0].delay);
    }

    #[test]
    fn a_forwarded_export_is_not_seeded_as_code() {
        let mut img = Img::new(64);
        img.text = vec![0xc3];
        let mut dir = vec![0u8; 40];
        // One "export" whose RVA points inside the export directory itself —
        // a forwarder string, not code.
        let table_rva = img.put(&[0u8; 4]);
        dir[20..24].copy_from_slice(&1u32.to_le_bytes());
        dir[28..32].copy_from_slice(&table_rva.to_le_bytes());
        let dir_rva = img.put(&dir);
        img.dirs[0] = (dir_rva, 64);
        // Patch the table entry to point at the directory.
        let off = (table_rva - RDATA_RVA) as usize;
        img.rdata[off..off + 4].copy_from_slice(&dir_rva.to_le_bytes());
        let buf = img.build();
        let pe = pe::parse_pe(&buf).unwrap();
        assert!(export_rvas(&pe, &buf).is_empty());
    }
}
