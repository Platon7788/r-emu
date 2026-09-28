//! `cargo run --release -p rdex --example funcpeval_triage` — what the false
//! starts of a `funcpeval` run actually *are*.
//!
//! # Why this exists
//!
//! `cargo xtask funcpeval` prints precision against a ground truth extracted
//! from a PDB through Microsoft's DIA API, counting only symbols tagged
//! `module_function`. On Chromium x64 that gives 16,546 "false" starts, while
//! this project's own held-out measurement over 23 Microsoft images says zero.
//! Both cannot be true in the same sense. Koo et al. (ACSAC'21) recomputed
//! Ghidra's 13,380 "false positives" against a different notion of a function
//! and found them real, which reordered the tool ranking; this tool is that
//! recomputation, for this map, on this corpus.
//!
//! It answers each false start with **what the image itself says about the
//! address** — its `.pdata` entry and that entry's `UNWIND_INFO`, the export
//! table, the import and delay-load address tables, the Guard CF table, the
//! SafeSEH table, the C++ EH `FuncInfo` funclets, the `__C_specific_handler`
//! scope tables — and with **what the first bytes decode to**. Neither is the
//! ground truth, so a verdict drawn from them is independent of the number
//! being checked.
//!
//! # What it prints
//!
//! 1. The independent facts, each counted over every false start. They
//!    overlap on purpose: an adjustor thunk is usually *also* a `.pdata`
//!    primary and *usually* in the Guard CF table, and a classification that
//!    hid that would be a worse answer than one that shows it.
//! 2. A disjoint classification under a stated priority, so the counts add up
//!    to the total exactly once.
//! 3. The first-instruction histogram, which is the check on the shape
//!    classifier rather than a conclusion of its own.
//! 4. Precision re-derived under a second, stated definition of "function
//!    start", printed **beside** the corpus's own and never in place of it.
//!
//! # Usage
//!
//! ```text
//! cargo run --release -p rdex --example funcpeval_triage -- \
//!     --binary <image> --truth <ground-truth file> [--dump <tsv>] [--samples N]
//! ```
//!
//! This is an off-line analysis like `cargo xtask funcpeval` and is **not** a
//! gate step: it needs a corpus this repository does not hold.

use iced_x86::{Decoder, DecoderOptions, Instruction, Mnemonic, OpKind, Register};
use rdex::function_map::{Evidence, FunctionMap};
use rdex::pe_cxx_eh::{EH_MAGIC_NUMBER1, EH_MAGIC_NUMBER3};
use rdex::pe_exception::{HandlerNames, RUNTIME_FUNCTION_INDIRECT, read_pe_exception_directory};
use rdex::pe_exports::{PeExportTarget, read_pe_exports};
use rdex::pe_image::PeImage;
use rdex::pe_imports::{read_pe_delay_imports, read_pe_imports};
use rdex::pe_load_config::{read_guard_cf_function_table, read_se_handler_table};
use rdex::pe_seeds::{cxx_seeds, scope_seeds};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

/// `UNW_FLAG_CHAININFO`, read out of the header byte here rather than through
/// `read_unwind_info`: this walks every one of ~382,000 entries and only needs
/// four bytes of each.
const CHAININFO: u8 = 0x4;
/// `UNW_FLAG_EHANDLER`.
const EHANDLER: u8 = 0x1;
/// `UNW_FLAG_UHANDLER`.
const UHANDLER: u8 = 0x2;

/// How much of the ground truth must land inside an executable section before
/// the derived load address is believed — the same floor `funcpeval` uses, for
/// the same reason: a wrong base reads as a recall collapse.
const MIN_TRUTH_IN_CODE: f64 = 0.99;

/// The `UNWIND_INFO` of one `.pdata` entry, decoded to the three things this
/// tool asks of it.
#[derive(Clone, Copy)]
struct Unwind {
    /// Its flag nibble.
    flags: u8,
    /// `SizeOfProlog`.
    prolog: u8,
    /// `CountOfCodes`.
    codes: u8,
    /// `ExceptionHandler`, when either handler flag is set.
    handler: Option<u32>,
    /// The four bytes after `ExceptionHandler`: where the language-specific
    /// data begins.
    language_data: Option<u32>,
}

/// What the first bytes of an address are.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
enum Shape {
    /// A single `jmp rel32`/`jmp rel8` and nothing else: a thunk body.
    TailJump,
    /// One to three register or immediate adjustments and then a `jmp rel32`
    /// — the shape of an MSVC/clang-cl adjustor thunk
    /// (`sub rcx, 8; jmp ?f@C@@UEAAXXZ`).
    AdjustorThunk,
    /// `jmp qword ptr [rip+disp]` into the import or delay-load address
    /// table: an import thunk.
    ImportJump,
    /// `mov reg, [reg]` and then an indirect `jmp` through it: the C-style
    /// virtual dispatch thunk clang-cl emits for a COM-shaped call.
    DispatchThunk,
    /// `jmp` through a register or a non-IAT memory operand.
    IndirectJump,
    /// The first instruction is one a function prologue begins with.
    Prologue,
    /// A body of at most four bytes that returns: `ret`, `xor eax,eax; ret`.
    Trivial,
    /// The first byte is `int3` or a `nop` form — padding, not a function.
    Padding,
    /// The first instruction did not decode.
    Undecodable,
    /// Decodes, but into none of the above.
    Other,
}

impl Shape {
    fn label(self) -> &'static str {
        match self {
            Shape::TailJump => "jmp rel32 only (thunk body)",
            Shape::AdjustorThunk => "adjust then jmp rel32 (adjustor thunk)",
            Shape::ImportJump => "jmp [rip+d] into the IAT (import thunk)",
            Shape::DispatchThunk => "load then indirect jmp (virtual dispatch thunk)",
            Shape::IndirectJump => "indirect jmp",
            Shape::Prologue => "a function prologue",
            Shape::Trivial => "a trivial returning body",
            Shape::Padding => "padding (int3/nop)",
            Shape::Undecodable => "does not decode",
            Shape::Other => "decodes, no shape matched",
        }
    }
}

/// Everything the image says about one address, gathered once.
struct Facts {
    rva: u32,
    /// The map's own evidence kinds, as `funcpeval` names them.
    evidence: BTreeSet<String>,
    /// `(end, unwind)` when the address is the `BeginAddress` of a
    /// non-chained `RUNTIME_FUNCTION`.
    primary: Option<(u32, Unwind)>,
    /// True when the address is the `BeginAddress` of a chained entry.
    fragment: bool,
    /// Its export name, when the export table names it.
    export: Option<String>,
    /// True when the Guard CF function table lists it.
    guard_cf: bool,
    /// The import the address's `jmp [rip+d]` goes through, when it does.
    import_thunk: Option<String>,
    /// True when the map called it a delay-load stub.
    delay_stub: bool,
    /// Which C++ EH funclet kind names it, read independently of the map.
    cxx_funclet: Option<&'static str>,
    /// True when a `__C_specific_handler` scope table names it as a filter
    /// or a `__finally`.
    scope_funclet: bool,
    /// True when the SafeSEH table lists it (x86 only).
    safeseh: bool,
    /// What the first bytes are.
    shape: Shape,
    /// The first instruction, as text — the check on `shape`.
    first: String,
    /// The `jmp rel32` target, when the shape has one.
    jump_target: Option<u32>,
    /// True when the jump target is a ground-truth function start.
    jumps_to_truth: bool,
    /// True when the jump target is a start the map reports.
    jumps_to_reported: bool,
    /// How many `0xcc` bytes immediately precede the address.
    padding_before: usize,
    /// How many `0xcc` bytes the address itself begins with, before the
    /// first byte that is not padding — non-zero means the address is *in*
    /// a padding run rather than at an instruction.
    padding_at: usize,
    /// The nearest ground-truth start within 32 bytes *after* this address,
    /// when every byte between the two is padding — the address is then the
    /// same function start, a few bytes early.
    near_truth: Option<u32>,
    /// True when the address lies strictly inside a ground-truth range.
    inside_truth: bool,
    /// True when the whole body — the `.pdata` extent, or the first
    /// instruction when there is none — lies in code the ground truth
    /// describes no function for at all.
    in_undescribed_code: bool,
    /// Another address with a byte-identical body, when the body is long
    /// enough for that to mean something.
    twin: Option<u32>,
    /// True when that twin is a ground-truth function start.
    twin_in_truth: bool,
}

/// Which disjoint class an address falls in, in priority order.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Class {
    ImportThunk,
    DelayLoadStub,
    Export,
    CxxFunclet,
    ScopeFunclet,
    Fragment,
    PaddingBeforeTruth,
    InPadding,
    AdjustorThunk,
    TailJumpThunk,
    DispatchThunk,
    IcfTwin,
    PdataPrologue,
    PdataOther,
    GuardCfOnly,
    OtherEvidence,
    NoEvidence,
}

impl Class {
    fn label(self) -> &'static str {
        match self {
            Class::ImportThunk => "an import thunk (jmp [rip+d] into the IAT)",
            Class::DelayLoadStub => "a delay-load stub (__imp_load_*)",
            Class::Export => "an export",
            Class::CxxFunclet => "a C++ EH funclet the FuncInfo names",
            Class::ScopeFunclet => "a scope-table funclet (__except filter / __finally)",
            Class::Fragment => "a .pdata chained fragment",
            Class::PaddingBeforeTruth => {
                "padding that runs into a ground-truth start (the address is the same function, a few bytes early)"
            }
            Class::AdjustorThunk => "an adjustor/ICF thunk: adjust, then jmp rel32",
            Class::TailJumpThunk => "an incremental-link thunk: jmp rel32 and nothing else",
            Class::DispatchThunk => "a virtual dispatch thunk: load, then indirect jmp",
            Class::IcfTwin => "a body byte-identical to another function's",
            Class::InPadding => "int3 padding, not an instruction — a table named it too early",
            Class::PdataPrologue => ".pdata primary, prologue bytes, nothing names it",
            Class::PdataOther => ".pdata primary, other bytes, nothing names it",
            Class::GuardCfOnly => "a Guard CF table entry and nothing else",
            Class::OtherEvidence => "other evidence only (a call target, a relocated pointer)",
            Class::NoEvidence => "no evidence survives",
        }
    }

    /// The order the classification tries them in.
    fn order() -> [Class; 17] {
        [
            Class::ImportThunk,
            Class::DelayLoadStub,
            Class::Export,
            Class::CxxFunclet,
            Class::ScopeFunclet,
            Class::Fragment,
            Class::PaddingBeforeTruth,
            Class::InPadding,
            Class::AdjustorThunk,
            Class::TailJumpThunk,
            Class::DispatchThunk,
            Class::IcfTwin,
            Class::PdataPrologue,
            Class::PdataOther,
            Class::GuardCfOnly,
            Class::OtherEvidence,
            Class::NoEvidence,
        ]
    }
}

fn classify(f: &Facts) -> Class {
    if f.import_thunk.is_some() || f.evidence.contains("import thunk") {
        return Class::ImportThunk;
    }
    if f.delay_stub {
        return Class::DelayLoadStub;
    }
    if f.export.is_some() {
        return Class::Export;
    }
    if f.cxx_funclet.is_some() {
        return Class::CxxFunclet;
    }
    // The map reaches a scope table three ways (`pe_seh`: by the handler's
    // name, by its code shape, by the table's structure) where
    // `pe_seeds::scope_seeds` reaches it only by name and shape, so the
    // map's own seed is part of this fact, not a substitute for it.
    if f.scope_funclet
        || f.evidence.contains("seed: __finally handler")
        || f.evidence.contains("seed: __except filter")
    {
        return Class::ScopeFunclet;
    }
    if f.fragment {
        return Class::Fragment;
    }
    if f.near_truth.is_some() {
        return Class::PaddingBeforeTruth;
    }
    if f.padding_at > 0 {
        return Class::InPadding;
    }
    if f.shape == Shape::AdjustorThunk {
        return Class::AdjustorThunk;
    }
    if f.shape == Shape::TailJump {
        return Class::TailJumpThunk;
    }
    if f.shape == Shape::DispatchThunk {
        return Class::DispatchThunk;
    }
    if f.twin.is_some() {
        return Class::IcfTwin;
    }
    if f.primary.is_some() {
        return if f.shape == Shape::Prologue {
            Class::PdataPrologue
        } else {
            Class::PdataOther
        };
    }
    if f.guard_cf && f.evidence.len() <= 1 {
        return Class::GuardCfOnly;
    }
    if f.evidence.is_empty() {
        return Class::NoEvidence;
    }
    Class::OtherEvidence
}

/// The ground truth of one image, at the base it was written at.
struct Truth {
    base: u64,
    starts: BTreeSet<u32>,
    ranges: Vec<(u32, u32)>,
    in_code: usize,
    total: usize,
}

impl Truth {
    /// How many bytes of `start..end` lie inside some ground-truth function.
    /// Zero means the ground truth describes no function for any of it — the
    /// address is in code the PDB's `module_function` list never claims.
    fn covered(&self, start: u32, end: u32) -> u32 {
        let mut total = 0u32;
        let mut i = match self.ranges.binary_search_by(|r| r.0.cmp(&start)) {
            Ok(i) => i,
            Err(0) => 0,
            Err(i) => i - 1,
        };
        while i < self.ranges.len() && self.ranges[i].0 < end {
            let (s, e) = self.ranges[i];
            total += e.min(end).saturating_sub(s.max(start));
            i += 1;
        }
        total
    }

    fn contains(&self, rva: u32) -> bool {
        match self.ranges.binary_search_by(|r| r.0.cmp(&rva)) {
            Ok(_) => true,
            Err(0) => false,
            Err(i) => {
                let (start, end) = self.ranges[i - 1];
                rva >= start && rva < end
            }
        }
    }
}

fn read_truth(path: &Path, image: &PeImage) -> Result<Truth, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut pairs: Vec<(u64, u64)> = Vec::new();
    for line in text.lines() {
        let mut fields = line.split_whitespace();
        let (Some(a), Some(b)) = (fields.next(), fields.next()) else {
            continue;
        };
        let (Ok(start), Ok(end)) = (
            u64::from_str_radix(a.trim_start_matches("0x"), 16),
            u64::from_str_radix(b.trim_start_matches("0x"), 16),
        ) else {
            continue;
        };
        pairs.push((start, end));
    }
    let size = image.size_of_image();
    let fits = |base: u64| {
        pairs
            .iter()
            .filter(|(s, _)| *s >= base && *s - base < size)
            .count()
    };
    let derived = pairs.iter().map(|(s, _)| *s).min().unwrap_or(0) & !0xFFFF;
    let base = if fits(image.base()) >= fits(derived) {
        image.base()
    } else {
        derived
    };
    let mut starts = BTreeSet::new();
    let mut ranges = BTreeSet::new();
    for (start, end) in pairs {
        let (Some(start), Some(end)) = (start.checked_sub(base), end.checked_sub(base)) else {
            continue;
        };
        let (Ok(start), Ok(end)) = (u32::try_from(start), u32::try_from(end)) else {
            continue;
        };
        if u64::from(start) >= size {
            continue;
        }
        starts.insert(start);
        if end > start {
            ranges.insert((start, end));
        }
    }
    let mut merged: Vec<(u32, u32)> = Vec::new();
    for (start, end) in ranges {
        match merged.last_mut() {
            Some(last) if start <= last.1 => last.1 = last.1.max(end),
            _ => merged.push((start, end)),
        }
    }
    let in_code = starts.iter().filter(|rva| image.is_code_rva(**rva)).count();
    let total = starts.len();
    Ok(Truth {
        base,
        starts,
        ranges: merged,
        in_code,
        total,
    })
}

/// The evidence kind's name, spelled exactly as `funcpeval` spells it, so the
/// two reports can be read side by side.
fn kind_of(evidence: &Evidence) -> String {
    match evidence {
        Evidence::Pdata { .. } => ".pdata primary".to_string(),
        Evidence::Fragment { .. } => ".pdata fragment".to_string(),
        Evidence::Seed(kind) => format!("seed: {}", kind.label()),
        Evidence::DirectCall { .. } => "direct call".to_string(),
        Evidence::DelayLoadStub { .. } => "delay-load stub".to_string(),
        Evidence::RelocatedPointer { .. } => "relocated pointer".to_string(),
        Evidence::VtableSlot { .. } => "RTTI vtable slot".to_string(),
        Evidence::ImportThunk { .. } => "import thunk".to_string(),
        Evidence::MethodDef { .. } => "MethodDef row".to_string(),
        other => format!("other ({other:?})"),
    }
}

/// `UNWIND_INFO` at `rva`, read from the mapped image by hand. `None` when the
/// four header bytes do not lie inside the image.
fn unwind_at(bytes: &[u8], rva: u32) -> Option<Unwind> {
    let at = rva as usize;
    let header = bytes.get(at..at + 4)?;
    let flags = header[0] >> 3;
    let codes = header[2];
    let after = at + 4 + 2 * ((usize::from(codes) + 1) & !1);
    let handler = if flags & (EHANDLER | UHANDLER) != 0 {
        bytes
            .get(after..after + 4)
            .map(|w| u32::from_le_bytes([w[0], w[1], w[2], w[3]]))
    } else {
        None
    };
    Some(Unwind {
        flags,
        prolog: header[1],
        codes,
        handler,
        language_data: handler.and(Some(after as u32 + 4)),
    })
}

/// Whether a mnemonic and its first operand are how a function prologue
/// begins. Deliberately narrow: the point is that the address looks like the
/// entry of a body, not that every real entry matches.
fn is_prologue_head(inst: &Instruction) -> bool {
    match inst.mnemonic() {
        // `push rbp` / `push rbx` / `push r15` / `push rdi`: the first thing
        // almost every non-leaf x64 prologue does.
        Mnemonic::Push => inst.op0_kind() == OpKind::Register,
        // `sub rsp, imm`.
        Mnemonic::Sub => inst.op0_register() == Register::RSP,
        // `mov [rsp+8], rbx` / `mov [rsp+10h], rsi`: the register-save form
        // clang-cl and MSVC both emit before `sub rsp`.
        Mnemonic::Mov => {
            inst.op0_kind() == OpKind::Memory
                && matches!(inst.memory_base(), Register::RSP | Register::RBP)
                && inst.op1_kind() == OpKind::Register
        }
        // `lea r11, [rsp-xx]` / `lea rbp, [rsp+xx]`: the big-frame form.
        Mnemonic::Lea => inst.memory_base() == Register::RSP,
        // CET.
        Mnemonic::Endbr64 | Mnemonic::Endbr32 => true,
        _ => false,
    }
}

/// Decode the first instructions at `rva` and say what the body is.
fn shape_at(
    bytes: &[u8],
    rva: u32,
    base: u64,
    bitness: u32,
    iat: &BTreeSet<u32>,
) -> (Shape, String, Option<u32>) {
    let at = rva as usize;
    let window = match bytes.get(at..(at + 48).min(bytes.len())) {
        Some(w) if !w.is_empty() => w,
        _ => return (Shape::Undecodable, "<off image>".to_string(), None),
    };
    let ip = base.wrapping_add(u64::from(rva));
    let mut decoder = Decoder::with_ip(bitness, window, ip, DecoderOptions::NONE);
    let mut insts: Vec<Instruction> = Vec::new();
    while decoder.can_decode() && insts.len() < 6 {
        let inst = decoder.decode();
        let invalid = inst.is_invalid();
        insts.push(inst);
        if invalid {
            break;
        }
    }
    let Some(first) = insts.first().copied() else {
        return (Shape::Undecodable, "<no instruction>".to_string(), None);
    };
    let text = format!("{first}");
    if first.is_invalid() {
        return (Shape::Undecodable, text, None);
    }
    let branch_target = |inst: &Instruction| -> Option<u32> {
        match inst.op0_kind() {
            OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64 => {
                u32::try_from(inst.near_branch_target().wrapping_sub(base)).ok()
            }
            _ => None,
        }
    };
    if first.mnemonic() == Mnemonic::Jmp {
        if let Some(target) = branch_target(&first) {
            return (Shape::TailJump, text, Some(target));
        }
        if first.op0_kind() == OpKind::Memory {
            // x64 spells it `jmp [rip+d]`; x86 spells the same thunk
            // `jmp dword ptr ds:[abs]`, and both name an IAT slot.
            let address = if first.is_ip_rel_memory_operand() {
                first.ip_rel_memory_address()
            } else {
                first.memory_displacement64()
            };
            let slot = u32::try_from(address.wrapping_sub(base)).ok();
            if slot.is_some_and(|s| iat.contains(&s)) {
                return (Shape::ImportJump, text, slot);
            }
        }
        return (Shape::IndirectJump, text, None);
    }
    // An adjustor thunk: up to three register/immediate fixups and then a
    // near `jmp`. `this` adjustment is the common one, but the shape is what
    // is recognised, not the register.
    let adjust = |inst: &Instruction| -> bool {
        matches!(
            inst.mnemonic(),
            Mnemonic::Sub | Mnemonic::Add | Mnemonic::Lea | Mnemonic::Mov | Mnemonic::Xor
        ) && inst.op0_kind() == OpKind::Register
    };
    for cut in 1..insts.len().min(4) {
        if insts[..cut].iter().all(adjust)
            && insts[cut].mnemonic() == Mnemonic::Jmp
            && let Some(target) = branch_target(&insts[cut])
        {
            return (Shape::AdjustorThunk, text, Some(target));
        }
    }
    // `mov rax, [rcx]; jmp qword ptr [rax+N]`, with an optional adjustment
    // between: a C-style virtual dispatch thunk, real code with a real entry.
    for cut in 1..insts.len().min(4) {
        if insts[..cut]
            .iter()
            .all(|i| i.mnemonic() == Mnemonic::Mov || adjust(i))
            && insts[cut].mnemonic() == Mnemonic::Jmp
            && branch_target(&insts[cut]).is_none()
            && insts[..cut].iter().any(|i| i.op1_kind() == OpKind::Memory)
        {
            return (Shape::DispatchThunk, text, None);
        }
    }
    if matches!(first.mnemonic(), Mnemonic::Int3 | Mnemonic::Nop) {
        return (Shape::Padding, text, None);
    }
    if first.mnemonic() == Mnemonic::Ret
        || (insts.len() >= 2 && insts[1].mnemonic() == Mnemonic::Ret && first.len() <= 3)
    {
        return (Shape::Trivial, text, None);
    }
    if is_prologue_head(&first) {
        return (Shape::Prologue, text, None);
    }
    (Shape::Other, text, None)
}

/// A cheap, order-dependent hash of a body, for finding byte-identical twins.
fn body_hash(body: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in body {
        h ^= u64::from(*b);
        h = h.wrapping_mul(0x1000_0000_01b3);
    }
    h ^= body.len() as u64;
    h.wrapping_mul(0x1000_0000_01b3)
}

/// The smallest body this tool will call a twin of another. Below it a match
/// says only that two functions both return zero.
const MIN_TWIN_BODY: usize = 16;

struct Args {
    binary: PathBuf,
    truth: PathBuf,
    dump: Option<PathBuf>,
    samples: usize,
}

fn parse_args() -> Result<Args, String> {
    let mut binary = None;
    let mut truth = None;
    let mut dump = None;
    let mut samples = 12usize;
    let mut argv = std::env::args().skip(1);
    while let Some(arg) = argv.next() {
        match arg.as_str() {
            "--binary" => binary = Some(PathBuf::from(argv.next().ok_or("--binary wants a path")?)),
            "--truth" => truth = Some(PathBuf::from(argv.next().ok_or("--truth wants a path")?)),
            "--dump" => dump = Some(PathBuf::from(argv.next().ok_or("--dump wants a path")?)),
            "--samples" => {
                samples = argv
                    .next()
                    .ok_or("--samples wants a count")?
                    .parse()
                    .map_err(|e| format!("--samples: {e}"))?;
            }
            other => return Err(format!("unknown argument {other}")),
        }
    }
    Ok(Args {
        binary: binary.ok_or("--binary is required")?,
        truth: truth.ok_or("--truth is required")?,
        dump,
        samples,
    })
}

/// How many `0xcc` bytes `rva` begins with, bounded at one page: the longest
/// inter-function filler run a linker emits is an alignment's worth, and a
/// bound keeps a whole `int3` section from being walked byte by byte.
fn int3_run(bytes: &[u8], rva: u32) -> usize {
    let mut n = 0usize;
    while n < 0x1000 && bytes.get(rva as usize + n).is_some_and(|b| *b == 0xcc) {
        n += 1;
    }
    n
}

/// Whether the first instruction at `rva` is a `nop` in any of its encodings
/// (`90`, `66 90`, `0f 1f /0` and the longer forms MSVC and clang-cl emit).
fn begins_with_nop(bytes: &[u8], bitness: u32, base: u64, rva: u32) -> bool {
    let at = rva as usize;
    let Some(window) = bytes.get(at..(at + 16).min(bytes.len())) else {
        return false;
    };
    if window.is_empty() {
        return false;
    }
    let mut decoder = Decoder::with_ip(
        bitness,
        window,
        base.wrapping_add(u64::from(rva)),
        DecoderOptions::NONE,
    );
    let inst = decoder.decode();
    !inst.is_invalid() && inst.mnemonic() == Mnemonic::Nop
}

/// Whether every instruction of `begin..end` is an `int3` or a `nop` (an
/// instruction that runs past `end`, or bytes that do not decode, are not).
fn only_int3_and_nops(bytes: &[u8], bitness: u32, base: u64, begin: u32, end: u32) -> bool {
    let Some(window) = bytes.get(begin as usize..(end as usize).min(bytes.len())) else {
        return false;
    };
    if window.is_empty() {
        return false;
    }
    let mut decoder = Decoder::with_ip(
        bitness,
        window,
        base.wrapping_add(u64::from(begin)),
        DecoderOptions::NONE,
    );
    while decoder.can_decode() {
        let inst = decoder.decode();
        if inst.is_invalid() || !matches!(inst.mnemonic(), Mnemonic::Int3 | Mnemonic::Nop) {
            return false;
        }
    }
    true
}

/// What a `.pdata` `BeginAddress` and a ground-truth function start actually
/// begin with — the measurement behind task PAD's rule, and the one that says
/// how far that rule may reach.
///
/// The three filler forms a linker emits between functions are counted
/// separately, because they are not the same kind of thing. `0xcc` (`int3`)
/// traps, and a compiler does not open a function with it, but hand-written
/// code can (ntdll x64's `DbgBreakPoint` is `int3; ret`), so the rule asks
/// whether the run is alignment filler. `0x90` and the
/// multi-byte `0f 1f` NOPs are legal first instructions, and MSVC's
/// `/hotpatch` puts one at the top of a function on purpose so that a jump
/// may replace it. The last two rows are therefore the control: they count
/// the correct starts a rule that skipped *those* fillers would move.
fn filler_census(
    bytes: &[u8],
    bitness: u32,
    base: u64,
    primary: &HashMap<u32, (u32, Unwind)>,
    truth: &Truth,
) {
    println!();
    println!("=== what a .pdata BeginAddress and a ground-truth start begin with ===");
    let mut int3_begins: Vec<(u32, usize, u32)> = Vec::new();
    let mut nop_begins = 0usize;
    let mut nop_begins_in_truth = 0usize;
    for (&begin, &(end, _)) in primary {
        let run = int3_run(bytes, begin);
        if run > 0 {
            int3_begins.push((begin, run, end));
        } else if begins_with_nop(bytes, bitness, base, begin) {
            nop_begins += 1;
            if truth.starts.contains(&begin) {
                nop_begins_in_truth += 1;
            }
        }
    }
    int3_begins.sort_unstable();
    let in_truth = int3_begins
        .iter()
        .filter(|(begin, _, _)| truth.starts.contains(begin))
        .count();
    let past_end = int3_begins
        .iter()
        .filter(|&&(begin, run, end)| u64::from(begin) + run as u64 >= u64::from(end))
        .count();
    println!(
        "{:>8}  .pdata primaries whose BeginAddress byte is 0xcc (int3 filler)",
        int3_begins.len()
    );
    println!("{in_truth:>8}  ... of them ground-truth function starts");
    println!(
        "{past_end:>8}  ... whose int3 run reaches or passes their own EndAddress (no code in the entry at all)"
    );
    let mut runs: BTreeMap<usize, usize> = BTreeMap::new();
    let mut aligned: BTreeMap<u32, usize> = BTreeMap::new();
    for &(begin, run, _) in &int3_begins {
        *runs.entry(run).or_default() += 1;
        let first = begin + run as u32;
        let align = [16u32, 8, 4, 2, 1]
            .into_iter()
            .find(|a| first.is_multiple_of(*a))
            .unwrap_or(1);
        *aligned.entry(align).or_default() += 1;
    }
    for (run, n) in &runs {
        println!("{n:>8}  ... with a run of {run} byte(s) before the first other byte");
    }
    for (align, n) in aligned.iter().rev() {
        println!("{n:>8}  ... whose first non-0xcc byte is {align}-byte aligned");
    }
    // The two questions the rule asks of an int3 begin (task PAD §7, fix
    // round 1 m5): does the run end on a 16-byte boundary more aligned than
    // the address it began at (the run is alignment filler), and does the
    // entry hold anything but int3 and nops (an entry of filler alone holds
    // no code)?
    let more_aligned = int3_begins
        .iter()
        .filter(|&&(begin, run, _)| {
            let end = begin + run as u32;
            end.is_multiple_of(16) && end.trailing_zeros() > begin.trailing_zeros()
        })
        .count();
    let only_filler = int3_begins
        .iter()
        .filter(|&&(begin, _, end)| only_int3_and_nops(bytes, bitness, base, begin, end))
        .count();
    println!(
        "{more_aligned:>8}  ... whose first non-0xcc byte is on a 16-byte boundary more aligned than the BeginAddress (the run is alignment filler)"
    );
    println!(
        "{only_filler:>8}  ... that hold nothing but int3 and nops from BeginAddress to EndAddress"
    );
    // The outliers by name: the entries whose run is not the common one, and
    // the entry whose run swallows its own extent. A rule is argued from
    // these, not from the modal case.
    let common = runs.iter().max_by_key(|(_, n)| **n).map(|(run, _)| *run);
    for &(begin, run, end) in &int3_begins {
        let odd_run = Some(run) != common;
        let odd_align = !(begin + run as u32).is_multiple_of(16);
        let no_code = u64::from(begin) + run as u64 >= u64::from(end);
        if odd_run || odd_align || no_code {
            let window = bytes
                .get(begin as usize..(begin as usize + 16).min(bytes.len()))
                .unwrap_or(&[]);
            let hex: Vec<String> = window.iter().map(|b| format!("{b:02x}")).collect();
            println!(
                "          {begin:#010x}..{end:#010x} run {run}, first other byte {:#010x}: {}",
                begin + run as u32,
                hex.join(" ")
            );
        }
    }
    println!(
        "{nop_begins:>8}  .pdata primaries whose first instruction is a nop (90, 66 90, 0f 1f ...)"
    );
    println!("{nop_begins_in_truth:>8}  ... of them ground-truth function starts");
    let truth_int3 = truth
        .starts
        .iter()
        .filter(|rva| int3_run(bytes, **rva) > 0)
        .count();
    let truth_nop = truth
        .starts
        .iter()
        .filter(|rva| begins_with_nop(bytes, bitness, base, **rva))
        .count();
    println!("{truth_int3:>8}  ground-truth function starts whose first byte is 0xcc");
    println!("{truth_nop:>8}  ground-truth function starts whose first instruction is a nop");
    // Named, because these are the correct starts a wider rule would move.
    for rva in truth
        .starts
        .iter()
        .filter(|rva| int3_run(bytes, **rva) > 0 || begins_with_nop(bytes, bitness, base, **rva))
    {
        let window = bytes
            .get(*rva as usize..(*rva as usize + 12).min(bytes.len()))
            .unwrap_or(&[]);
        let hex: Vec<String> = window.iter().map(|b| format!("{b:02x}")).collect();
        println!(
            "          {rva:#010x} is a ground-truth start, and a .pdata primary: {}; its bytes: {}",
            primary.contains_key(rva),
            hex.join(" ")
        );
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("funcpeval_triage: {message}");
            ExitCode::FAILURE
        }
    }
}

#[allow(clippy::too_many_lines)]
fn run() -> Result<(), String> {
    let args = parse_args()?;
    let file =
        std::fs::read(&args.binary).map_err(|e| format!("{}: {e}", args.binary.display()))?;
    let image = PeImage::load(&file).map_err(|e| format!("the loader refused it: {e}"))?;
    let base = image.base();
    let bytes = image.image().to_flat();
    let bitness = if image.is_64_bit() { 64 } else { 32 };
    let truth = read_truth(&args.truth, &image)?;
    if truth.total == 0 {
        return Err("not one ground-truth address is an RVA of this image".to_string());
    }
    let in_code = truth.in_code as f64 / truth.total as f64;
    if in_code < MIN_TRUTH_IN_CODE {
        return Err(format!(
            "only {} of {} ground-truth starts are in an executable section at base {:#x} ({in_code:.4}, floor {MIN_TRUTH_IN_CODE}) — the load address is wrong",
            truth.in_code, truth.total, truth.base
        ));
    }
    // The leading label is padded with a width specifier rather than with
    // literal spaces: a run of spaces inside a message is what
    // `no_string_literal_carries_indentation_baked_into_the_middle_of_it`
    // refuses, and rightly.
    println!("{:<11}{}", "image", args.binary.display());
    println!(
        "           {} bytes, {}, ImageBase {base:#x}, ground truth at {:#x}",
        file.len(),
        if image.is_64_bit() { "PE32+" } else { "PE32" },
        truth.base
    );
    println!(
        "{:<11}{} starts, {} merged ranges, {:.4} inside an executable section",
        "truth",
        truth.total,
        truth.ranges.len(),
        in_code
    );

    // ---- the image's own tables -------------------------------------------
    let pdata =
        read_pe_exception_directory(&image).map_err(|e| format!("the exception directory: {e}"))?;
    let mut primary: HashMap<u32, (u32, Unwind)> = HashMap::new();
    let mut fragment: BTreeSet<u32> = BTreeSet::new();
    let mut indirect = 0usize;
    for entry in &pdata {
        if entry.unwind_info & RUNTIME_FUNCTION_INDIRECT != 0 {
            indirect += 1;
            fragment.insert(entry.begin);
            continue;
        }
        let Some(unwind) = unwind_at(&bytes, entry.unwind_info) else {
            continue;
        };
        if unwind.flags & CHAININFO != 0 {
            fragment.insert(entry.begin);
        } else {
            primary.insert(entry.begin, (entry.end, unwind));
        }
    }
    println!(
        "{:<11}{} entries: {} primaries, {} chained fragments ({indirect} of them RUNTIME_FUNCTION_INDIRECT)",
        "pdata",
        pdata.len(),
        primary.len(),
        fragment.len()
    );
    filler_census(&bytes, bitness, base, &primary, &truth);
    // Every entry, once, before the aliases below are added — what the twin
    // search walks and what the census counted.
    let primary_entries: Vec<(u32, u32)> = primary.iter().map(|(&b, &(e, _))| (b, e)).collect();
    // A `BeginAddress` the map moved over `int3` filler (task PAD) names the
    // same entry as the start the map moved it to: both addresses are listed
    // here, so that "the image's own .pdata declares it a function start" is
    // true of whichever of the two the map reports. The alias is read off the
    // map itself — every function whose `Evidence::Pdata { begin, .. }` is
    // not its `start` — rather than from a copy of the rule (task PAD fix
    // round 1, m6), so the tool cannot disagree with the map it measures.
    let map = FunctionMap::of_with_type_recovery(&image);
    let mut aliases: Vec<(u32, u32, (u32, Unwind))> = Vec::new();
    for function in map.functions() {
        for evidence in &function.evidence {
            if let Evidence::Pdata { begin, .. } = evidence
                && *begin != function.start
                && let Some(&entry) = primary.get(begin)
            {
                aliases.push((function.start, *begin, entry));
            }
        }
    }
    let moved_begins = aliases.len();
    // The alias back to the entry's own `BeginAddress`, which is where its
    // body starts for the byte-identical-twin search.
    let mut begin_of: HashMap<u32, u32> = HashMap::new();
    for (rva, begin, entry) in aliases {
        begin_of.insert(rva, begin);
        primary.entry(rva).or_insert(entry);
    }
    println!(
        "{:<11}{moved_begins} primary BeginAddress(es) the map moved over int3 filler are listed here under the start the map reports too, so that a map which reports either address is read the same way",
        "filler"
    );

    let mut exports: BTreeMap<u32, String> = BTreeMap::new();
    for export in read_pe_exports(&image).map_err(|e| format!("the export table: {e}"))? {
        if let PeExportTarget::Address { rva } = export.target {
            exports.insert(
                rva,
                export
                    .name
                    .unwrap_or_else(|| format!("#{}", export.ordinal)),
            );
        }
    }
    let guard_cf: BTreeSet<u32> = read_guard_cf_function_table(&image)
        .map_err(|e| format!("the Guard CF table: {e}"))?
        .into_iter()
        .map(|entry| entry.rva)
        .collect();
    let safeseh: BTreeSet<u32> = read_se_handler_table(&image)
        .map_err(|e| format!("the SafeSEH table: {e}"))?
        .into_iter()
        .collect();
    let mut iat: BTreeSet<u32> = BTreeSet::new();
    let mut iat_names: HashMap<u32, String> = HashMap::new();
    for import in read_pe_imports(&image)
        .map_err(|e| format!("the import table: {e}"))?
        .into_iter()
        .chain(read_pe_delay_imports(&image).map_err(|e| format!("the delay imports: {e}"))?)
    {
        iat.insert(import.iat_rva);
        iat_names.insert(import.iat_rva, import.trampoline_name());
    }
    println!(
        "{:<11}{} exports, {} Guard CF entries, {} SafeSEH entries, {} IAT slots",
        "tables",
        exports.len(),
        guard_cf.len(),
        safeseh.len(),
        iat.len()
    );

    // The C++ EH funclets and the scope-table funclets, read here rather than
    // taken from the map: the question this tool asks about them is whether
    // the map's own seeding is a reader gap, and a gap cannot check itself.
    let all_imports = read_pe_imports(&image).map_err(|e| format!("the import table: {e}"))?;
    let all_exports = read_pe_exports(&image).map_err(|e| format!("the export table: {e}"))?;
    let handler_names = HandlerNames::new(&image, &all_imports, &all_exports);
    let resolve = |va: u64| handler_names.resolve(va);
    let (cxx, cxx_notes) = cxx_seeds(&image, &resolve).map_err(|e| format!("cxx_seeds: {e}"))?;
    let mut cxx_funclets: HashMap<u32, &'static str> = HashMap::new();
    for seed in &cxx {
        if let Ok(rva) = u32::try_from(seed.va.wrapping_sub(base)) {
            cxx_funclets.insert(rva, seed.kind.label());
        }
    }
    let (scopes, scope_notes) =
        scope_seeds(&image, &resolve).map_err(|e| format!("scope_seeds: {e}"))?;
    let scope_funclets: BTreeSet<u32> = scopes
        .iter()
        .filter_map(|seed| u32::try_from(seed.va.wrapping_sub(base)).ok())
        .collect();
    println!(
        "{:<11}{} C++ EH funclet addresses, {} scope-table funclet addresses that `scope_seeds` reaches by the handler's name or code shape (the map reaches more through `pe_seh`'s structural recognition, and those show as its own `__finally`/`__except` seeds)",
        "funclets",
        cxx_funclets.len(),
        scope_funclets.len()
    );
    for (label, notes) in [("cxx_seeds", &cxx_notes), ("scope_seeds", &scope_notes)] {
        if !notes.is_empty() {
            println!("           {label} left {} diagnostic(s):", notes.len());
            for entry in notes.iter().take(8) {
                println!(
                    "             {} {} {}: {}",
                    entry.code,
                    entry.severity.word(),
                    entry.subject,
                    entry.message
                );
            }
        }
    }
    // How many functions could have C++ EH data at all, and which handler
    // each names. A handler nothing resolves is the reader-gap hypothesis; a
    // handler that resolves and yields no funclets is the compiler one.
    let mut handlers: BTreeMap<u32, usize> = BTreeMap::new();
    for (_, unwind) in primary.values() {
        if let Some(handler) = unwind.handler {
            *handlers.entry(handler).or_default() += 1;
        }
    }
    let with_handler: usize = handlers.values().sum();
    println!(
        "{:<11}{with_handler} primaries name a language handler, over {} distinct handler RVAs",
        "handlers",
        handlers.len()
    );
    let mut ranked: Vec<(u32, usize)> = handlers.into_iter().collect();
    ranked.sort_by_key(|(rva, count)| (std::cmp::Reverse(*count), *rva));
    let memory = image.as_memory();
    // The language-specific data of every function that names a handler,
    // grouped by handler, so an unresolved handler can still be asked the
    // one question that settles item 6: does its data start with a C++
    // `FuncInfo` magic? If it does, its funclets are being missed; if it
    // does not, there are none to miss.
    let mut cxx_magic: BTreeMap<u32, usize> = BTreeMap::new();
    for entry in &pdata {
        if entry.unwind_info & RUNTIME_FUNCTION_INDIRECT != 0 {
            continue;
        }
        let Some(unwind) = unwind_at(&bytes, entry.unwind_info) else {
            continue;
        };
        let (Some(handler), Some(data)) = (unwind.handler, unwind.language_data) else {
            continue;
        };
        // For a C++ handler the language-specific data is one DWORD: the RVA
        // of the `FuncInfo`. The magic is a level further in.
        let word = |rva: u32| {
            bytes
                .get(rva as usize..rva as usize + 4)
                .map(|w| u32::from_le_bytes([w[0], w[1], w[2], w[3]]))
        };
        let magic = word(data).and_then(word);
        if magic.is_some_and(|m| (EH_MAGIC_NUMBER1..=EH_MAGIC_NUMBER3).contains(&m)) {
            *cxx_magic.entry(handler).or_default() += 1;
        }
    }
    let mut unresolved_with_cxx_data = 0usize;
    for (rva, count) in ranked.iter().take(32) {
        let kind = rdex::pe_exception::resolve_handler_kind(&memory, base, *rva, &resolve);
        let named = match &kind {
            Some(k) => format!("{k:?}"),
            None => "unresolved by name and by shape".to_string(),
        };
        let cxx = cxx_magic.get(rva).copied().unwrap_or(0);
        if kind.is_none() {
            unresolved_with_cxx_data += cxx;
        }
        println!(
            "             {rva:#010x} used by {count:>7} functions, {cxx:>5} of whose handler data begins with a C++ FuncInfo magic: {named}"
        );
    }
    println!(
        "           {unresolved_with_cxx_data} function(s) name a handler nothing identifies AND carry C++ FuncInfo data — those are the funclets a reader gap would be losing"
    );

    // ---- the map (built above, where the filler aliases are read off it) --
    let reported: BTreeSet<u32> = map.functions().iter().map(|f| f.start).collect();
    let mut evidence_of: HashMap<u32, BTreeSet<String>> = HashMap::new();
    for function in map.functions() {
        evidence_of.insert(
            function.start,
            function.evidence.iter().map(kind_of).collect(),
        );
    }
    // Item 6 of the brief: are the funclet seeds few because the reader
    // misses them, or because this compiler emits few? Both halves are
    // answered from the image: how many funclet addresses exist at all, how
    // many the map reports, how many have a `.pdata` entry of their own, and
    // how many lie inside a ground-truth range rather than beside one.
    let funclet_own_pdata = cxx_funclets
        .keys()
        .filter(|rva| primary.contains_key(rva))
        .count();
    let funclet_inside = cxx_funclets
        .keys()
        .filter(|rva| truth.contains(**rva))
        .count();
    let funclet_is_truth = cxx_funclets
        .keys()
        .filter(|rva| truth.starts.contains(rva))
        .count();
    let funclet_reported = cxx_funclets
        .keys()
        .filter(|rva| reported.contains(rva))
        .count();
    println!(
        "{:<11}of the {} C++ EH funclet addresses: {funclet_own_pdata} have a primary .pdata entry of their own, {funclet_inside} lie inside a ground-truth range, {funclet_is_truth} are ground-truth starts, {funclet_reported} the map reports",
        "funclets",
        cxx_funclets.len()
    );

    let false_starts: Vec<u32> = reported
        .iter()
        .copied()
        .filter(|rva| !truth.starts.contains(rva))
        .collect();
    let tp = reported.len() - false_starts.len();
    println!(
        "{:<11}{} starts reported, {tp} in the ground truth, {} not",
        "map",
        reported.len(),
        false_starts.len()
    );

    // ---- byte-identical twins ---------------------------------------------
    // Over every `.pdata` primary, because a twin is only interesting when the
    // other copy is a *named* function, and named functions are in the truth.
    let mut by_body: HashMap<u64, Vec<u32>> = HashMap::new();
    for (begin, end) in &primary_entries {
        let (Some(from), Some(to)) = (usize::try_from(*begin).ok(), usize::try_from(*end).ok())
        else {
            continue;
        };
        if to <= from || to > bytes.len() || to - from < MIN_TWIN_BODY {
            continue;
        }
        by_body
            .entry(body_hash(&bytes[from..to]))
            .or_default()
            .push(*begin);
    }

    // ---- gather ------------------------------------------------------------
    let mut facts: Vec<Facts> = Vec::with_capacity(false_starts.len());
    for rva in &false_starts {
        let rva = *rva;
        let evidence = evidence_of.get(&rva).cloned().unwrap_or_default();
        let (shape, first, jump_target) = shape_at(&bytes, rva, base, bitness, &iat);
        let import_thunk = if shape == Shape::ImportJump {
            jump_target.and_then(|slot| iat_names.get(&slot).cloned())
        } else {
            None
        };
        let mut padding_before = 0usize;
        let mut at = rva as usize;
        while at > 0 && padding_before < 16 && bytes[at - 1] == 0xcc {
            at -= 1;
            padding_before += 1;
        }
        let mut padding_at = 0usize;
        while padding_at < 64
            && bytes
                .get(rva as usize + padding_at)
                .is_some_and(|b| *b == 0xcc)
        {
            padding_at += 1;
        }
        // A ground-truth start a few bytes on, with nothing but padding in
        // between: the same function, named one address too early. `0x90`
        // and `0x0f 0x1f` are the other two fillers a linker emits.
        let near_truth = truth
            .starts
            .range(rva.saturating_add(1)..rva.saturating_add(33))
            .next()
            .copied()
            .filter(|next| {
                let (from, to) = (rva as usize, *next as usize);
                to <= bytes.len()
                    && bytes[from..to]
                        .iter()
                        .all(|b| matches!(b, 0xcc | 0x90 | 0x66 | 0x0f | 0x1f | 0x00))
            });
        let (twin, twin_in_truth) = match primary.get(&rva) {
            Some((end, _)) => {
                // The body is the entry's, from its own `BeginAddress` — the
                // same bytes `by_body` hashed, filler prefix and all.
                let begin = begin_of.get(&rva).copied().unwrap_or(rva);
                let from = begin as usize;
                let to = *end as usize;
                if to > from && to <= bytes.len() && to - from >= MIN_TWIN_BODY {
                    let others = by_body
                        .get(&body_hash(&bytes[from..to]))
                        .map(Vec::as_slice)
                        .unwrap_or(&[]);
                    let other = others.iter().copied().find(|o| *o != begin);
                    let in_truth = others
                        .iter()
                        .any(|o| *o != begin && truth.starts.contains(o));
                    (other, in_truth)
                } else {
                    (None, false)
                }
            }
            None => (None, false),
        };
        facts.push(Facts {
            rva,
            evidence,
            primary: primary.get(&rva).copied(),
            fragment: fragment.contains(&rva),
            export: exports.get(&rva).cloned(),
            guard_cf: guard_cf.contains(&rva),
            import_thunk,
            delay_stub: evidence_of
                .get(&rva)
                .is_some_and(|e| e.contains("delay-load stub")),
            cxx_funclet: cxx_funclets.get(&rva).copied(),
            scope_funclet: scope_funclets.contains(&rva),
            safeseh: safeseh.contains(&rva),
            shape,
            first,
            jump_target: if shape == Shape::ImportJump {
                None
            } else {
                jump_target
            },
            jumps_to_truth: jump_target
                .is_some_and(|t| shape != Shape::ImportJump && truth.starts.contains(&t)),
            jumps_to_reported: jump_target
                .is_some_and(|t| shape != Shape::ImportJump && reported.contains(&t)),
            padding_before,
            padding_at,
            near_truth,
            inside_truth: truth.contains(rva),
            in_undescribed_code: {
                let end = primary
                    .get(&rva)
                    .map_or(rva.saturating_add(1), |(end, _)| *end);
                truth.covered(rva, end.max(rva.saturating_add(1))) == 0
            },
            twin,
            twin_in_truth,
        });
    }

    // ---- 1. the independent facts, overlapping ----------------------------
    let total = facts.len();
    let pct = |n: usize| {
        if total == 0 {
            0.0
        } else {
            100.0 * n as f64 / total as f64
        }
    };
    println!();
    println!("=== what the image says about each of the {total} false starts (overlapping) ===");
    let count = |p: &dyn Fn(&Facts) -> bool| facts.iter().filter(|f| p(f)).count();
    let rows: Vec<(&str, usize)> = vec![
        (
            "the image's own .pdata declares it a function start (a primary RUNTIME_FUNCTION)",
            count(&|f| f.primary.is_some()),
        ),
        (
            "  ... and that entry names a language handler",
            count(&|f| f.primary.is_some_and(|(_, u)| u.handler.is_some())),
        ),
        (
            "  ... and that entry has zero unwind codes (a leaf or a funclet body)",
            count(&|f| f.primary.is_some_and(|(_, u)| u.codes == 0)),
        ),
        (
            "a .pdata chained fragment (UNW_FLAG_CHAININFO or RUNTIME_FUNCTION_INDIRECT)",
            count(&|f| f.fragment),
        ),
        ("an export", count(&|f| f.export.is_some())),
        (
            "an import thunk (jmp [rip+d] into the IAT)",
            count(&|f| f.import_thunk.is_some()),
        ),
        ("a delay-load stub", count(&|f| f.delay_stub)),
        (
            "listed in the Guard CF function table",
            count(&|f| f.guard_cf),
        ),
        ("listed in the SafeSEH handler table", count(&|f| f.safeseh)),
        (
            "a C++ EH funclet the FuncInfo names",
            count(&|f| f.cxx_funclet.is_some()),
        ),
        (
            "a scope-table funclet (__except filter, __finally)",
            count(&|f| f.scope_funclet),
        ),
        (
            "its body is byte-identical to another .pdata function's",
            count(&|f| f.twin.is_some()),
        ),
        (
            "  ... and that other function is in the ground truth",
            count(&|f| f.twin_in_truth),
        ),
        (
            "the bytes are a jmp rel32 and nothing else",
            count(&|f| f.shape == Shape::TailJump),
        ),
        (
            "  ... whose target is a ground-truth function",
            count(&|f| f.shape == Shape::TailJump && f.jumps_to_truth),
        ),
        (
            "the bytes adjust a register and then jmp rel32 (adjustor thunk)",
            count(&|f| f.shape == Shape::AdjustorThunk),
        ),
        (
            "  ... whose target is a ground-truth function",
            count(&|f| f.shape == Shape::AdjustorThunk && f.jumps_to_truth),
        ),
        (
            "the first instruction is a prologue head",
            count(&|f| f.shape == Shape::Prologue),
        ),
        (
            "preceded by at least one 0xcc padding byte",
            count(&|f| f.padding_before > 0),
        ),
        (
            "lies strictly inside a ground-truth function's range",
            count(&|f| f.inside_truth),
        ),
        (
            "its whole body lies in code the ground truth describes no function for",
            count(&|f| f.in_undescribed_code),
        ),
        (
            "  ... and the body is a whole .pdata extent, not one byte",
            count(&|f| f.in_undescribed_code && f.primary.is_some()),
        ),
        (
            "a Guard CF entry lying strictly inside a ground-truth function",
            count(&|f| f.guard_cf && f.inside_truth),
        ),
        (
            "the address is itself int3 padding, not an instruction",
            count(&|f| f.padding_at > 0),
        ),
        (
            "  ... and the first instruction is within 8 bytes of it",
            count(&|f| f.padding_at > 0 && f.padding_at <= 8),
        ),
        (
            "  ... and the image's own .pdata is what named it",
            count(&|f| f.padding_at > 0 && f.primary.is_some()),
        ),
        (
            "is padding running into a ground-truth start within 32 bytes",
            count(&|f| f.near_truth.is_some()),
        ),
        (
            "  ... and the image's own .pdata is what put it there",
            count(&|f| f.near_truth.is_some() && f.primary.is_some()),
        ),
        (
            "the bytes jump to an address the map itself reports as a start",
            count(&|f| f.jumps_to_reported),
        ),
        (
            "the bytes jump somewhere, to a start or not",
            count(&|f| f.jump_target.is_some()),
        ),
        (
            "carries no evidence the map recorded at all",
            count(&|f| f.evidence.is_empty()),
        ),
    ];
    for (label, n) in rows {
        println!("{n:>8}  {:>6.2}%  {label}", pct(n));
    }

    // ---- 2. the disjoint classification -----------------------------------
    let mut classes: BTreeMap<Class, Vec<&Facts>> = BTreeMap::new();
    for f in &facts {
        classes.entry(classify(f)).or_default().push(f);
    }
    println!();
    println!("=== the same {total}, classified once each, in priority order ===");
    let mut sum = 0usize;
    for class in Class::order() {
        let members = classes.get(&class).map(Vec::as_slice).unwrap_or(&[]);
        if members.is_empty() {
            continue;
        }
        sum += members.len();
        let in_guard = members.iter().filter(|f| f.guard_cf).count();
        let padded = members.iter().filter(|f| f.padding_before > 0).count();
        let inside = members.iter().filter(|f| f.inside_truth).count();
        println!(
            "{:>8}  {:>6.2}%  {}",
            members.len(),
            pct(members.len()),
            class.label()
        );
        let with_pdata = members.iter().filter(|f| f.primary.is_some()).count();
        let undescribed = members.iter().filter(|f| f.in_undescribed_code).count();
        println!(
            "                    of them {in_guard} in the Guard CF table, {with_pdata} with a .pdata primary, {padded} preceded by padding, {inside} inside a ground-truth range, {undescribed} in code the ground truth describes no function for"
        );
        for f in members.iter().take(args.samples) {
            let names: Vec<&str> = f.evidence.iter().map(String::as_str).collect();
            println!(
                "                    {:#010x}  {:<28}  [{}]",
                f.rva,
                f.first,
                names.join(", ")
            );
        }
    }
    println!("{sum:>8}  total, which must equal {total}");
    if sum != total {
        return Err(format!(
            "the classification covered {sum} of {total} false starts — it is not a partition"
        ));
    }

    // ---- 2b. the SafeSEH table, in full (brief item 5) --------------------
    // x86 has no `.pdata`, so the only table that names code beyond Guard CF
    // is `SEHandlerTable`. Task 11b capped this class at 33 on two SysWOW64
    // images; on Chromium it is an order of magnitude larger, and the
    // question is whether the entries are the same shape.
    if !safeseh.is_empty() {
        let in_truth = safeseh
            .iter()
            .filter(|rva| truth.starts.contains(rva))
            .count();
        let in_guard = safeseh.iter().filter(|rva| guard_cf.contains(rva)).count();
        let mut shapes: BTreeMap<Shape, usize> = BTreeMap::new();
        let mut heads: BTreeMap<String, usize> = BTreeMap::new();
        for rva in &safeseh {
            let (shape, first, _) = shape_at(&bytes, *rva, base, bitness, &iat);
            *shapes.entry(shape).or_default() += 1;
            *heads
                .entry(first.split_whitespace().next().unwrap_or("?").to_string())
                .or_default() += 1;
        }
        println!();
        println!(
            "=== the SafeSEH handler table, all {} entries ===",
            safeseh.len()
        );
        println!(
            "{in_truth} are ground-truth function starts, {in_guard} are also Guard CF entries"
        );
        for (shape, n) in &shapes {
            println!("{n:>8}  {}", shape.label());
        }
        for (head, n) in &heads {
            println!("{n:>8}  first mnemonic {head}");
        }
        // The `__ehhandler$` shape is `mov eax, <FuncInfo>; jmp <handler>`,
        // with or without a `/GS` cookie check in front. Where the whole
        // table jumps to a handful of addresses, and those addresses are a
        // C++ frame handler, the class is settled without any PDB.
        let mut targets: BTreeMap<u32, usize> = BTreeMap::new();
        let mut with_funcinfo = 0usize;
        for rva in &safeseh {
            let at = *rva as usize;
            for probe in at..at + 0x40 {
                let Some(window) = bytes.get(probe..probe + 10) else {
                    break;
                };
                if window[0] != 0xb8 || window[5] != 0xe9 {
                    continue;
                }
                let jump = i32::from_le_bytes([window[6], window[7], window[8], window[9]]);
                let target = (probe as i64 + 10 + i64::from(jump)) as u64;
                let Ok(target) = u32::try_from(target) else {
                    break;
                };
                with_funcinfo += 1;
                *targets.entry(target).or_default() += 1;
                break;
            }
        }
        println!(
            "{with_funcinfo:>8}  carry `mov eax, imm32; jmp rel32` within 64 bytes of the entry — the __ehhandler$ shape"
        );
        let mut ranked: Vec<(u32, usize)> = targets.into_iter().collect();
        ranked.sort_by_key(|(rva, n)| (std::cmp::Reverse(*n), *rva));
        for (target, n) in ranked.iter().take(8) {
            let kind = rdex::pe_exception::resolve_handler_kind(&memory, base, *target, &resolve);
            println!(
                "{n:>8}  of them jump to {target:#010x}, which resolves to {}",
                kind.map_or("nothing by name or by shape".to_string(), |k| format!(
                    "{k:?}"
                ))
            );
        }
        // Task PAD, D2: the guards the oracle's `is_eh_handler_thunk` is to
        // rely on, each measured before it is relied on. The old recogniser
        // required the `/GS` cookie preamble; the new one reads the tail from
        // the entry and asks the immediate to be a C++ `FuncInfo`.
        let magic_at = |va: u32| -> Option<u32> {
            let rva = u64::from(va).checked_sub(base)?;
            let at = usize::try_from(rva).ok()?;
            bytes
                .get(at..at + 4)
                .map(|w| u32::from_le_bytes([w[0], w[1], w[2], w[3]]))
        };
        let mut gs_preamble = 0usize;
        let mut tail_at_entry = 0usize;
        let mut with_magic = 0usize;
        let mut to_code = 0usize;
        let mut accepted = 0usize;
        let mut accepted_in_truth = 0usize;
        let mut accepted_targets: BTreeSet<u32> = BTreeSet::new();
        for rva in &safeseh {
            let at = *rva as usize;
            let mut head = at;
            while bytes.get(head) == Some(&0x90) && head < at + 2 {
                head += 1;
            }
            if bytes.get(head..head + 7) == Some(&[0x8b, 0x54, 0x24, 0x08, 0x8d, 0x42, 0x0c]) {
                gs_preamble += 1;
            }
            if bytes.get(at) == Some(&0xb8) && bytes.get(at + 5) == Some(&0xe9) {
                tail_at_entry += 1;
            }
            // As the oracle's `eh_handler_thunk_target` reads it (fix round
            // 2, item 4): a pair that fails the checks is not the tail, and
            // the scan goes on. The magic and code counts are of the first
            // pair, as before.
            let mut first = true;
            for probe in at..at + 0x40 {
                let Some(window) = bytes.get(probe..probe + 10) else {
                    break;
                };
                if window[0] != 0xb8 || window[5] != 0xe9 {
                    continue;
                }
                let func_info = u32::from_le_bytes([window[1], window[2], window[3], window[4]]);
                let jump = i32::from_le_bytes([window[6], window[7], window[8], window[9]]);
                let target = u32::try_from(probe as i64 + 10 + i64::from(jump)).ok();
                let magic = magic_at(func_info).is_some_and(|m| {
                    (EH_MAGIC_NUMBER1..=EH_MAGIC_NUMBER3).contains(&(m & 0x1FFF_FFFF))
                });
                let code = target.is_some_and(|t| image.is_code_rva(t));
                if first {
                    with_magic += usize::from(magic);
                    to_code += usize::from(code);
                    first = false;
                }
                if magic && code {
                    accepted += 1;
                    accepted_in_truth += usize::from(truth.starts.contains(rva));
                    accepted_targets.extend(target);
                    break;
                }
            }
        }
        println!(
            "{gs_preamble:>8}  begin (after at most two nops) with the /GS preamble 8b 54 24 08 8d 42 0c — what the old recogniser required"
        );
        println!(
            "{tail_at_entry:>8}  are `mov eax, imm32; jmp rel32` at the entry itself, with nothing in front"
        );
        println!(
            "{with_magic:>8}  of the tails name an immediate whose first dword is a C++ FuncInfo magic (0x19930520..=0x19930522)"
        );
        println!("{to_code:>8}  of the tails jump to a code RVA");
        println!(
            "{accepted:>8}  are the __ehhandler$ class by the new rule (tail within 0x40 bytes, FuncInfo magic, jump into code), {accepted_in_truth} of them ground-truth function starts, over {} distinct handler(s): {:#x?}",
            accepted_targets.len(),
            accepted_targets.iter().take(8).collect::<Vec<_>>()
        );
        for rva in safeseh.iter().take(args.samples) {
            let (_, first, _) = shape_at(&bytes, *rva, base, bitness, &iat);
            let window = bytes
                .get(*rva as usize..(*rva as usize + 12).min(bytes.len()))
                .unwrap_or(&[]);
            let hex: Vec<String> = window.iter().map(|b| format!("{b:02x}")).collect();
            println!(
                "          {rva:#010x}  {:<28}  {}  {}",
                first,
                hex.join(" "),
                if truth.starts.contains(rva) {
                    "in the ground truth"
                } else {
                    "not in the ground truth"
                }
            );
        }
    }

    // ---- 3. the first-instruction histogram -------------------------------
    println!();
    println!("=== what the first instruction of a false start is ===");
    let mut shapes: BTreeMap<Shape, usize> = BTreeMap::new();
    let mut firsts: HashMap<String, usize> = HashMap::new();
    for f in &facts {
        *shapes.entry(f.shape).or_default() += 1;
        let head = f.first.split_whitespace().next().unwrap_or("?").to_string();
        *firsts.entry(head).or_default() += 1;
    }
    for (shape, n) in &shapes {
        println!("{n:>8}  {:>6.2}%  {}", pct(*n), shape.label());
    }
    let mut heads: Vec<(String, usize)> = firsts.into_iter().collect();
    heads.sort_by_key(|(name, n)| (std::cmp::Reverse(*n), name.clone()));
    println!("   the twelve commonest first mnemonics:");
    for (name, n) in heads.iter().take(12) {
        println!("{n:>8}  {:>6.2}%  {name}", pct(*n));
    }

    // ---- 4. precision under a second definition ---------------------------
    //
    // Definition A, the corpus's: a function start is an address DIA tags
    // `module_function` in this image's PDB.
    //
    // Definition B, stated here: A, **plus** an address that is not strictly
    // inside an A function and that the image itself declares to be the first
    // byte of a separately entered code unit —
    //   (i)   the Guard CF function table lists it (the linker's own list of
    //         addresses an indirect branch may legally land on);
    //   (ii)  it is the `BeginAddress` of a non-chained `RUNTIME_FUNCTION`
    //         whose whole extent lies in code A describes no function for;
    //   (iii) the import, delay-load or export tables define a thunk at it;
    //   (iv)  the SafeSEH handler table lists it — the x86 counterpart of
    //         (i): an address the OS dispatcher itself may call.
    // A funclet, a jump-table target, and anything else strictly inside an A
    // function stay false under B: B never disagrees with A about code A
    // describes, it only speaks where A is silent. That is what makes it a
    // floor rather than a competitor.
    let strictly_inside = |f: &Facts| f.inside_truth || f.padding_at > 0;
    let clause_i = |f: &Facts| f.guard_cf;
    let clause_ii = |f: &Facts| f.primary.is_some() && f.in_undescribed_code;
    let clause_iii = |f: &Facts| f.import_thunk.is_some() || f.delay_stub || f.export.is_some();
    // `strictly_inside` also refuses an address that is itself a run of
    // `int3`: that is not an instruction boundary, whatever a table says
    // about it, so it is false under B too.
    let clause_iv = |f: &Facts| f.safeseh;
    let defensible = |f: &Facts| {
        !strictly_inside(f) && (clause_i(f) || clause_ii(f) || clause_iii(f) || clause_iv(f))
    };
    let real = facts.iter().filter(|f| defensible(f)).count();
    let described: u64 = truth.ranges.iter().map(|(s, e)| u64::from(e - s)).sum();
    let code: u64 = image
        .sections()
        .iter()
        .filter(|s| s.characteristics & 0x2000_0020 != 0)
        .map(|s| u64::from(s.virtual_size))
        .sum();
    println!();
    println!("=== precision under two definitions of a function start ===");
    println!(
        "The ground truth's ranges describe {described} bytes of the image's {code} bytes of executable section — it is not a partition of the code, and {} of the {total} false starts have their whole body in the part it never claims.",
        facts.iter().filter(|f| f.in_undescribed_code).count()
    );
    let corpus_p = tp as f64 / reported.len() as f64;
    let ours_p = (tp + real) as f64 / reported.len() as f64;
    println!(
        "A  {corpus_p:.5}  ({tp} of {} reported) — a start is an address DIA tags module_function",
        reported.len()
    );
    println!(
        "B  {ours_p:.5}  ({} of {} reported) — A, plus an address outside every A function that the image's own tables make the first byte of a separately entered code unit",
        tp + real,
        reported.len()
    );
    println!(
        "   {:<48}{}",
        "clause (i) Guard CF entry:",
        facts
            .iter()
            .filter(|f| !strictly_inside(f) && clause_i(f))
            .count()
    );
    println!(
        "   {:<48}{}",
        "clause (ii) .pdata primary in undescribed code:",
        facts
            .iter()
            .filter(|f| !strictly_inside(f) && !clause_i(f) && clause_ii(f))
            .count()
    );
    println!(
        "   {:<48}{}",
        "clause (iii) an import/delay/export thunk:",
        facts
            .iter()
            .filter(|f| !strictly_inside(f) && !clause_i(f) && !clause_ii(f) && clause_iii(f))
            .count()
    );
    println!(
        "   {:<48}{}",
        "clause (iv) a SafeSEH handler table entry:",
        facts
            .iter()
            .filter(|f| !strictly_inside(f)
                && !clause_i(f)
                && !clause_ii(f)
                && !clause_iii(f)
                && clause_iv(f))
            .count()
    );
    let unresolved = total - real;
    println!("   {unresolved} false starts are left under B, and they are the honest remainder");
    let mut remainder: BTreeMap<Class, usize> = BTreeMap::new();
    for f in facts.iter().filter(|f| !defensible(f)) {
        *remainder.entry(classify(f)).or_default() += 1;
    }
    for class in Class::order() {
        if let Some(n) = remainder.get(&class) {
            println!("     {n:>6}  {}", class.label());
        }
    }

    // ---- the dump ---------------------------------------------------------
    if let Some(path) = &args.dump {
        let mut out = String::new();
        out.push_str(
            "rva\tclass\tshape\tfirst\tpdata\tfragment\tguardcf\tsafeseh\tcxx\tscope\texport\timport\ttwin\tpad\tinside\tundescribed\tevidence\n",
        );
        for f in &facts {
            let names: Vec<&str> = f.evidence.iter().map(String::as_str).collect();
            out.push_str(&format!(
                "{:#x}\t{}\t{:?}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
                f.rva,
                classify(f).label(),
                f.shape,
                f.first,
                f.primary.map_or(String::new(), |(end, u)| format!(
                    "{:#x}..{:#x} flags={:#x} codes={} prolog={}",
                    f.rva, end, u.flags, u.codes, u.prolog
                )),
                f.fragment,
                f.guard_cf,
                f.safeseh,
                f.cxx_funclet.unwrap_or(""),
                f.scope_funclet,
                f.export.clone().unwrap_or_default(),
                f.import_thunk.clone().unwrap_or_default(),
                f.twin.map_or(String::new(), |t| format!("{t:#x}")),
                f.padding_before,
                f.inside_truth,
                f.in_undescribed_code,
                names.join(","),
            ));
        }
        std::fs::write(path, out).map_err(|e| format!("{}: {e}", path.display()))?;
        println!();
        println!("wrote {} rows to {}", facts.len(), path.display());
    }
    Ok(())
}
