//! The anchors (task R22 §4.1): call sites whose shape compiler metadata
//! or the caller's own code ties to a CRT helper role, so the body they
//! call is a **candidate** for that role. An anchor never decides a kind:
//! the certificate does ([`super::certificate`]).
//!
//! | shape | width | rule |
//! |---|---|---|
//! | `AllocLarge` | x64 | in a function with `.pdata`: `mov eax,N; call X; sub rsp,rax` inside `[begin, begin + SizeOfProlog)`, and the primary `UNWIND_INFO`'s `UWOP_ALLOC_LARGE`/`_SMALL` code whose `CodeOffset` is the offset just past that `sub` allocates exactly N |
//! | `ProbeThenSub` | x86 | `mov eax,N; call X; sub esp,eax` in a prologue window |
//! | `AllocaNoSub` | x86 | `mov eax,N; call X`, the next instruction not `sub esp,eax`; `0x1000 <= N < 16 MiB`, `N % 4 == 0`; in a prologue window |
//! | `SmallN` | both | either probe shape with `N < 0x1000` (`/Gs0`) |
//! | `CookieSlot` | both | the prologue reads the load config's `SecurityCookie` global, `xor`s it with the stack or frame pointer and stores it to slot S; an epilogue loads S, applies the same `xor`, then `call X` |
//!
//! The x86 **prologue window** is the 32 bytes from a function's entry (a
//! start the function map holds: its functions and the candidates its x86
//! discovery did not refuse, [`opens_a_run`]), or the 32 bytes after a `push ebp; mov
//! ebp, esp` pair or its `push ebp; lea ebp, [esp + d]` spelling (MSVC's
//! `/O2` EH frame, measured on the S0c fixtures). The window from an entry
//! takes in the constant-size `_alloca` right after `__SEH_prolog4`
//! (SysWOW64 ntdll and combase, measured in slice S2). Fix round 1, review
//! I6: no window opens after a `ret`, a `jmp`, an `int3` or a `nop` inside
//! a function (every join and every aligned loop head would be an
//! "entry"); measured on L1 and L2, the recall of every row held.
//! A `mov eax,N; call X` pair that ends a run is judged as not followed
//! by `sub esp, eax` (review M9).
//!
//! No site outside a window is anchored. An out-of-window tier (a target
//! with at least two `N >= 0x1000` sites outside every window, ranked after
//! the in-window shapes) was measured in slice S4 on 2026-10-23 and not
//! adopted: L1 and L2 hold one such site in all (SysWOW64 ntdll, `N =
//! 0x1000`, at its `_alloca_probe_16`), so the tier proposed nothing and
//! gained no recall.
//!
//! **What is independent of the run.** The x64 probe anchor is bound to the
//! unwind code the compiler wrote for the same frame: the `.pdata` record
//! states the allocation the call site asks the probe for. The cookie
//! anchor's prologue-to-epilogue slot pairing is independent of the body
//! run; the cookie's address is not, since both read the load config's
//! `SecurityCookie` (a forged load config moves both together).
//!
//! The code is read once, by a linear decode of each run between two
//! starts (every executable section's first byte, every function start of
//! the map and every candidate start that [`opens_a_run`]), under [`MAX_CODE_SCAN_BYTES_PER_IMAGE`]; the
//! x64 prologues are read from `.pdata`.
//!
//! **The x86 prefilter (task R22 S4b, falsifier 3).** On x86 each run is
//! decoded only as far as a site can end in it, which a byte scan bounds
//! ([`SiteFilter`]); most runs hold no such bytes and are not decoded at
//! all. Its conditions are necessary ones, so the sites are the whole
//! sweep's (the unit tests hold the two to each other; the oracle found them
//! identical on every L1 and L2 image on 2026-10-23); every run is charged
//! to the byte budget either way. The whole sweep had cost 1.26 to 2.37
//! times the function map's build on SysWOW64, because a whole linear
//! decode of x86 code alone costs about what the map does (11.7 ms against
//! 11.3 ms on SysWOW64 kernelbase, measured); with the prefilter and the
//! listed named pass, medians of three runs from 0.50 to 0.72 (0.44 to
//! 0.73 per run, at `ddd6ddea`, 2026-10-23). The prefilter serves the
//! anchors only: a pass asked for the entries (the caller's symbols, with
//! no list of where they start) decodes every run whole, so what the named
//! pass asks never depends on which runs could hold a site; given that list
//! ([`CrtHelperOptions::with_symbol_list`](super::CrtHelperOptions::with_symbol_list)),
//! the named pass asks there and needs no entry. On x64 every run is
//! decoded whole, as before.

use std::collections::{HashMap, HashSet};

use iced_x86::{Code, Decoder, DecoderOptions, Instruction, Mnemonic, OpKind, Register};
use object::pe;

use super::AnchorShape;
use crate::cancel::{Cancelled, Checkpoint, PER_DECODED_KIB};
use crate::function_map::{Candidate, CandidateReason, FunctionMap};
use crate::limits::MAX_CODE_SCAN_BYTES_PER_IMAGE;
use crate::parsed_image::ParsedImage;
use crate::pe_exception::{
    RUNTIME_FUNCTION_INDIRECT, UNW_FLAG_CHAININFO, UNW_FLAG_EHANDLER, UNW_FLAG_UHANDLER,
    UnwindCode, read_unwind_info_typed,
};
use crate::pe_image::PeImage;

/// The x86 prologue window after `push ebp; mov ebp, esp`, in bytes.
pub(super) const FRAME_WINDOW: u32 = 32;
/// The smallest size `AllocaNoSub` and `ProbeThenSub` take as large; below
/// it the site is `SmallN`.
pub(super) const LARGE_N: u64 = 0x1000;
/// The largest size an x86 alloca anchor takes (16 MiB, exclusive).
pub(super) const ALLOCA_N_END: u64 = 16 << 20;

/// Which roles an anchor proposes its target for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(super) enum Family {
    /// A balanced probe: `StackProbe`.
    Balanced,
    /// A probe that moves the stack pointer: `AllocaProbe`, then the
    /// aligned ones.
    Alloca,
    /// The cookie check.
    Cookie,
}

/// One anchor site.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Site {
    pub(super) shape: AnchorShape,
    pub(super) family: Family,
    /// The `call`'s RVA.
    pub(super) at: u32,
    /// What it calls, as an RVA (a thunk or the body).
    pub(super) target: u32,
    /// N, for a probe site.
    pub(super) size: Option<u64>,
}

/// What the scan found.
#[derive(Debug, Default)]
pub(super) struct Scan {
    pub(super) sites: Vec<Site>,
    /// Bytes decoded by the linear pass.
    pub(super) decoded: u64,
    /// `MAX_CODE_SCAN_BYTES_PER_IMAGE` was reached: the code past it was not
    /// searched.
    pub(super) capped: bool,
    /// The language handlers `UNWIND_INFO`s name, by handler RVA, with how
    /// many records name each (x64).
    pub(super) handlers: Vec<(u32, u32)>,
    /// Every instruction the linear pass found at an entry (a run's first,
    /// or the first after a `ret`, a `jmp`, an `int3` or padding), when
    /// asked for: where a caller's symbols are asked for a name besides the
    /// function map's starts (a label the map holds no start for, such as
    /// `_alloca_probe_8` after `_alloca_probe_16`'s tail jump).
    pub(super) entries: Vec<u32>,
}

/// The absolute address a memory operand names: RIP-relative (x64) or a
/// bare displacement (x86, no base and no index).
fn fixed_address(instruction: &Instruction, operand: u32) -> Option<u64> {
    if instruction.op_kind(operand) != OpKind::Memory {
        return None;
    }
    if instruction.is_ip_rel_memory_operand() {
        return Some(instruction.ip_rel_memory_address());
    }
    (instruction.memory_base() == Register::None && instruction.memory_index() == Register::None)
        .then(|| instruction.memory_displacement64())
}

fn is_mov_eax_imm(instruction: &Instruction) -> Option<u64> {
    (instruction.code() == Code::Mov_r32_imm32 && instruction.op0_register() == Register::EAX)
        .then(|| u64::from(instruction.immediate32()))
}

fn call_target(instruction: &Instruction, base: u64) -> Option<u32> {
    matches!(
        instruction.code(),
        Code::Call_rel32_64 | Code::Call_rel32_32
    )
    .then(|| instruction.near_branch_target())
    .and_then(|va| va.checked_sub(base))
    .and_then(|rva| u32::try_from(rva).ok())
}

/// `sub rsp, rax` / `sub esp, eax`, in either encoding.
fn is_sub_sp_ax(instruction: &Instruction, wide: bool) -> bool {
    let (sp, ax) = if wide {
        (Register::RSP, Register::RAX)
    } else {
        (Register::ESP, Register::EAX)
    };
    instruction.mnemonic() == Mnemonic::Sub
        && instruction.op_count() == 2
        && instruction.op0_kind() == OpKind::Register
        && instruction.op1_kind() == OpKind::Register
        && instruction.op0_register() == sp
        && instruction.op1_register() == ax
}

fn is_frame_pointer(register: Register) -> bool {
    matches!(
        register,
        Register::RSP | Register::RBP | Register::ESP | Register::EBP
    )
}

/// `xor r, sp|bp`: the register `xor`ed.
fn xor_with_frame(instruction: &Instruction) -> Option<Register> {
    (instruction.mnemonic() == Mnemonic::Xor
        && instruction.op_count() == 2
        && instruction.op0_kind() == OpKind::Register
        && instruction.op1_kind() == OpKind::Register
        && is_frame_pointer(instruction.op1_register()))
    .then(|| instruction.op0_register())
}

/// A stack slot: the base register and the displacement.
type Slot = (Register, i64);

fn slot_of(instruction: &Instruction, operand: u32) -> Option<Slot> {
    (instruction.op_kind(operand) == OpKind::Memory
        && is_frame_pointer(instruction.memory_base())
        && instruction.memory_index() == Register::None)
        .then(|| {
            (
                instruction.memory_base(),
                instruction.memory_displacement64() as i64,
            )
        })
}

/// `mov ebp, esp`, or `lea ebp, [esp + d]` (no index): the frame pointer
/// set from the stack pointer.
fn sets_frame_pointer(instruction: &Instruction) -> bool {
    if instruction.op_count() != 2
        || instruction.op0_kind() != OpKind::Register
        || !matches!(instruction.op0_register(), Register::EBP | Register::RBP)
    {
        return false;
    }
    match instruction.mnemonic() {
        Mnemonic::Mov => {
            instruction.op1_kind() == OpKind::Register
                && matches!(instruction.op1_register(), Register::ESP | Register::RSP)
        }
        Mnemonic::Lea => {
            matches!(instruction.memory_base(), Register::ESP | Register::RSP)
                && instruction.memory_index() == Register::None
        }
        _ => false,
    }
}

/// Whether the instruction ends a function's straight line: what may come
/// before the first instruction of the next one.
fn ends_straight_line(instruction: &Instruction) -> bool {
    matches!(
        instruction.mnemonic(),
        Mnemonic::Ret | Mnemonic::Jmp | Mnemonic::Int3 | Mnemonic::Nop
    ) || instruction.is_invalid()
}

/// The per-run state of the linear pass.
#[derive(Default)]
struct RunState {
    /// The last three instructions, newest last, each with whether it was
    /// at a function entry (the run's first, at a start the map holds).
    recent: Vec<(Instruction, bool)>,
    /// The prologue's cookie pairing: the register the global was read
    /// into, how many instructions ago; then the register after the `xor`.
    cookie_read: Option<(Register, u8)>,
    cookie_xored: Option<(Register, u8)>,
    /// The slots a prologue stored the `xor`ed cookie to.
    slots: HashSet<Slot>,
    /// An epilogue's load of a slot into `rcx`/`ecx`: the slot as named,
    /// the bytes the stack pointer moved up since (pops), and how many
    /// instructions ago.
    slot_loaded: Option<(Slot, i64, u8)>,
    /// The loaded slot was `xor`ed: the next instruction is the site if it
    /// is a `call`.
    slot_xored: bool,
    /// The end of the last `push ebp; mov ebp, esp` pair.
    frame_end: Option<u64>,
    /// The function entry the run starts at, when its start is one the
    /// map holds (review I6: a window opens at a function's entry, never
    /// after a `ret`, a `jmp`, an `int3` or a `nop` inside one).
    entry_ip: Option<u64>,
    /// Whether the instruction being read is at that entry.
    at_entry: bool,
    /// Whether the instruction being read follows a `ret`, a `jmp`, an
    /// `int3` or padding (or is the run's first): where a caller's symbols
    /// are asked for a name ([`Scan::entries`]), never a window.
    after_break: bool,
}

/// Scan `parsed` for anchor sites. `cookie_va` is the load config's
/// `SecurityCookie`, when it states one.
pub(super) fn scan(
    parsed: &ParsedImage<'_>,
    map: &FunctionMap,
    cookie_va: Option<u64>,
    collect_entries: bool,
    checkpoint: &Checkpoint<'_>,
) -> Result<Scan, Cancelled> {
    let mut known: Vec<u32> = map.functions().iter().map(|f| f.start).collect();
    known.extend(
        map.candidates()
            .iter()
            .filter(|c| opens_a_run(c, map.is_64_bit()))
            .map(|c| c.start),
    );
    scan_from(
        parsed,
        &known,
        cookie_va,
        collect_entries,
        MAX_CODE_SCAN_BYTES_PER_IMAGE,
        Sweep::Prefiltered,
        checkpoint,
    )
}

/// Whether a candidate start opens a run of the linear pass (`wide`: the
/// map is a PE32+ image's).
///
/// On x64 every candidate does, as in FACTS 29: there is no x86 discovery,
/// and `NotInGuardTable` is a relocated pointer left unproven. On x86 only
/// a candidate the discovery did not judge does (FACTS 29's unproven call
/// targets, and the targets of a discovery that was capped or did not
/// run). A candidate it judged and refused names code it found not to be an
/// entry (a scope funclet, an address inside another body, a continuation
/// no Guard CF table names); opening a run there would split the function
/// around it, and a cookie check's prologue from its epilogue (task
/// X86-SUITE: the catch funclet and its continuation of MSVC's
/// `crt_helpers.cpp` x86 `/O2` builds cost the blind pass both GS roles).
/// The cost: a real entry the discovery refused opens no prologue window,
/// and the linear decode does not resynchronise there; the L1 and L2
/// oracles measured no loss.
fn opens_a_run(candidate: &Candidate, wide: bool) -> bool {
    if wide {
        return true;
    }
    match candidate.reason {
        CandidateReason::Unproven
        | CandidateReason::NotJudged
        | CandidateReason::NoRelocations
        | CandidateReason::MachineNotI386 => true,
        CandidateReason::InsideBody { .. }
        | CandidateReason::ProposerDemoted { .. }
        | CandidateReason::ScopeFunclet { .. }
        | CandidateReason::JumpThunkTarget { .. }
        | CandidateReason::ImportThunk { .. }
        | CandidateReason::Overlap { .. }
        | CandidateReason::BodyInconsistent { .. }
        | CandidateReason::NotInGuardTable
        | CandidateReason::Data => false,
    }
}

/// Which runs the linear pass decodes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Sweep {
    /// Every run, whole: the pass before slice S4b, which the unit tests
    /// hold the prefiltered one to.
    #[cfg(test)]
    Whole,
    /// On x86, each run only as far as a site can end in it
    /// ([`site_limit_x86`]). Elsewhere, every run.
    Prefiltered,
}

/// [`scan`] over the function starts `known` (the map's functions and the
/// candidates that [`opens_a_run`]), the linear pass decoding at most `max_bytes`: the door the
/// unit tests use.
fn scan_from(
    parsed: &ParsedImage<'_>,
    known: &[u32],
    cookie_va: Option<u64>,
    collect_entries: bool,
    max_bytes: u64,
    sweep: Sweep,
    checkpoint: &Checkpoint<'_>,
) -> Result<Scan, Cancelled> {
    let image = parsed.image();
    let wide = image.is_64_bit();
    let mut out = Scan::default();
    if wide {
        prologues_x64(parsed, checkpoint, &mut out)?;
    }
    let pass = Pass {
        cookie_va,
        wide,
        collect_entries,
        max_bytes,
        // The entries are every run's (S2 ruling 2): a pass asked for them
        // decodes every run whole, prefilter or not (the controller's
        // ruling on S4b).
        filter: match sweep {
            Sweep::Prefiltered if !collect_entries => SiteFilter::for_x86(wide, cookie_va),
            _ => None,
        },
    };
    linear(image, known, &pass, checkpoint, &mut out)?;
    Ok(out)
}

/// What the linear pass is asked.
struct Pass {
    cookie_va: Option<u64>,
    wide: bool,
    collect_entries: bool,
    /// [`MAX_CODE_SCAN_BYTES_PER_IMAGE`], or a test's lower figure.
    max_bytes: u64,
    /// The x86 byte prefilter, when the pass may use it.
    filter: Option<SiteFilter>,
}

/// The x86 byte prefilter (task R22 S4b): a run is decoded for sites only
/// as far as its bytes hold what a site needs ([`site_limit_x86`]). Each
/// condition is necessary, never a guess, so the prefilter decides no site:
/// the sites are the whole sweep's, the unit tests hold it to that
/// ([`Sweep::Whole`]), and so did the oracle over L1 and L2 on 2026-10-23.
///
/// It is used only where the byte conditions are the decoder's: x86, and a
/// cookie address a 16-bit displacement cannot spell (`0x10000 <= va <
/// 0xFFFF_0000`), or no cookie. On x64 every run is decoded, as before (the
/// cookie read is RIP-relative, and the x64 cost was already below the
/// function map's).
#[derive(Debug, Clone, Copy)]
struct SiteFilter {
    cookie: Option<[u8; 4]>,
}

impl SiteFilter {
    fn for_x86(wide: bool, cookie_va: Option<u64>) -> Option<Self> {
        if wide {
            return None;
        }
        match cookie_va {
            None => Some(SiteFilter { cookie: None }),
            Some(va) if (0x1_0000..0xFFFF_0000).contains(&va) => Some(SiteFilter {
                cookie: Some(u32::try_from(va).ok()?.to_le_bytes()),
            }),
            Some(_) => None,
        }
    }
}

/// The legacy prefixes an x86 instruction may carry before its opcode.
fn is_legacy_prefix(byte: u8) -> bool {
    matches!(
        byte,
        0x26 | 0x2E | 0x36 | 0x3E | 0x64 | 0x65 | 0x66 | 0x67 | 0xF0 | 0xF2 | 0xF3
    )
}

/// The most an x86 instruction's legacy prefixes take (15 bytes, less the
/// opcode).
const PREFIX_BYTES: usize = 14;

/// The end of a `call rel32` (`E8 cd`) that starts at `at`, past at most
/// [`PREFIX_BYTES`] legacy prefixes.
fn call_rel32_end(bytes: &[u8], mut at: usize) -> Option<usize> {
    for _ in 0..=PREFIX_BYTES {
        match bytes.get(at) {
            Some(0xE8) => return Some(at + 5),
            Some(&b) if is_legacy_prefix(b) => at += 1,
            _ => return None,
        }
    }
    None
}

/// Whether an instruction that sets the frame pointer from the stack
/// pointer ([`sets_frame_pointer`]: `mov ebp, esp` as `8B EC` or `89 E5`,
/// `lea ebp, [esp + d]` as `8D 2C|6C|AC` with an index-free `esp` SIB) ends
/// in `(at - 46, at + 7]`: the window a `mov eax, N` whose `B8` is at `at`
/// would open in (the `mov` starts at most 14 prefixes before its `B8`, and
/// within 32 bytes of the frame's end).
fn frame_set_before(bytes: &[u8], at: usize) -> bool {
    let from = at.saturating_sub(46 + 7);
    let to = (at + 7).min(bytes.len());
    (from..to).any(|p| {
        let end = match (bytes[p], bytes.get(p + 1), bytes.get(p + 2)) {
            (0x8B, Some(0xEC), _) | (0x89, Some(0xE5), _) => p + 2,
            (0x8D, Some(&modrm @ (0x2C | 0x6C | 0xAC)), Some(&sib)) if sib & 0x3F == 0x24 => {
                p + match modrm {
                    0x2C => 3,
                    0x6C => 4,
                    _ => 7,
                }
            }
            _ => return false,
        };
        end + 46 > at && end <= at + 7
    })
}

/// How far into an x86 run's `bytes` a site can end ([`SiteFilter`]): the
/// offset past which the pass need decode no instruction, or `None` when
/// the run can hold no site. `entry`: the run starts at a start the map
/// holds.
///
/// Every site ends with a `call rel32` (`E8`) at most 14 legacy prefixes
/// after a fixed lead:
///
/// - a probe site's `mov eax, N` (`B8 id`), in a prologue window: within 46
///   bytes of the run's start when it is an entry, or after an instruction
///   that sets the frame pointer ([`frame_set_before`]);
/// - a cookie site's epilogue `xor ecx, ebp|esp` (`33 CD`, `33 CC`,
///   `31 E9`, `31 E1`), after a prologue: the global's address (four bytes,
///   little-endian, a displacement or a `moffs32`) followed within 45 bytes
///   (three instructions) by an `xor r32, ebp|esp` (`33` with `modrm & C6 =
///   C4`, `31` with `modrm & F0 = E0`).
///
/// The bound is one past the last such `call`'s end: the instruction that
/// starts there, which a probe site's shape reads, is decoded too
/// ([`decode_run`] stops after the first instruction that reaches it).
fn site_limit_x86(bytes: &[u8], filter: SiteFilter, entry: bool) -> Option<usize> {
    // The most a lead's `call` can end past the lead: `B8 id`, or the
    // two-byte `xor`, then the prefixes and `E8 cd`.
    const PROBE_REACH: usize = 5 + PREFIX_BYTES + 5;
    const EPILOGUE_REACH: usize = 2 + PREFIX_BYTES + 5;
    let mut last: Option<usize> = None;
    // The probe leads, last first, until none earlier can end later.
    for at in memchr::memrchr_iter(0xB8, bytes) {
        if last.is_some_and(|end| at + PROBE_REACH <= end) {
            break;
        }
        if let Some(end) = call_rel32_end(bytes, at + 5)
            && ((entry && at < 46) || frame_set_before(bytes, at))
        {
            last = last.max(Some(end));
        }
    }
    // The first prologue: the global read, then its `xor` with the frame.
    // Every occurrence of the address's bytes, overlapping ones included
    // (review I-1: `memmem::find_iter` skips a match that overlaps the one
    // before, and an address such as `10 8B 0D 10` can hide the real read
    // that way).
    let prologue = filter.cookie.and_then(|cookie| {
        memchr::memchr_iter(cookie[0], bytes)
            .filter(|&c| bytes.get(c..c + 4) == Some(&cookie[..]))
            .find_map(|c| {
                let window = bytes.get(c + 4..)?;
                // The `xor` is one of the next three instructions: its opcode at
                // most 44 bytes on, and its ModRM byte after it.
                window[..window.len().min(46)]
                    .windows(2)
                    .position(|w| {
                        (w[0] == 0x33 && w[1] & 0xC6 == 0xC4)
                            || (w[0] == 0x31 && w[1] & 0xF0 == 0xE0)
                    })
                    .map(|x| c + 4 + x)
            })
    });
    // The epilogues after it, each lead last first, until none earlier can
    // end later.
    if let Some(prologue) = prologue {
        let from = prologue + 1;
        let tail = &bytes[from..];
        for lead in [[0x33, 0xCD], [0x33, 0xCC], [0x31, 0xE9], [0x31, 0xE1]] {
            for x in memchr::memmem::rfind_iter(tail, &lead) {
                if last.is_some_and(|end| from + x + EPILOGUE_REACH <= end) {
                    break;
                }
                last = last.max(call_rel32_end(tail, x + 2).map(|end| from + end));
            }
        }
    }
    last.map(|end| end + 1)
}

/// x64: the `AllocLarge`/`SmallN` sites in each primary `.pdata` prologue,
/// bound to their unwind code, and the language handlers the records name.
fn prologues_x64(
    parsed: &ParsedImage<'_>,
    checkpoint: &Checkpoint<'_>,
    out: &mut Scan,
) -> Result<(), Cancelled> {
    let image = parsed.image();
    let Ok(table) = parsed.exception_directory() else {
        return Ok(());
    };
    let memory = image.as_memory();
    let base = image.base();
    let mut handlers: HashMap<u32, u32> = HashMap::new();
    let mut stride = checkpoint.stride(PER_DECODED_KIB);
    for function in table {
        if stride.tick() {
            return Err(Cancelled);
        }
        if function.unwind_info & RUNTIME_FUNCTION_INDIRECT != 0 {
            continue;
        }
        let Ok(info) = read_unwind_info_typed(&memory, base, function.unwind_info) else {
            continue;
        };
        if info.flags & UNW_FLAG_CHAININFO != 0 {
            continue;
        }
        if info.flags & (UNW_FLAG_EHANDLER | UNW_FLAG_UHANDLER) != 0
            && let Some(handler) = info.handler_rva
        {
            *handlers.entry(handler).or_default() += 1;
        }
        let prolog = u32::from(info.size_of_prolog);
        if prolog == 0 {
            continue;
        }
        let Some(end) = function.begin.checked_add(prolog) else {
            continue;
        };
        // Every byte held, as in the linear pass: a prologue that runs into
        // zero fill, or past the image, is no prologue.
        if held_end(image, function.begin, end) != Some(end) {
            continue;
        }
        let Some(bytes) =
            crate::work_meter::image(image).get(function.begin as usize..end as usize)
        else {
            continue;
        };
        let ip = base.saturating_add(u64::from(function.begin));
        let mut decoder = Decoder::with_ip(64, &bytes, ip, DecoderOptions::NONE);
        let mut window: Vec<Instruction> = Vec::with_capacity(3);
        while decoder.can_decode() {
            let instruction = crate::work_meter::decode(&mut decoder);
            if instruction.is_invalid() {
                break;
            }
            if window.len() == 3 {
                window.remove(0);
            }
            window.push(instruction);
            let [mov, call, sub] = window.as_slice() else {
                continue;
            };
            let (Some(size), Some(target)) = (is_mov_eax_imm(mov), call_target(call, base)) else {
                continue;
            };
            if !is_sub_sp_ax(sub, true) {
                continue;
            }
            // The offset just past the `sub`, from `BeginAddress`: the
            // `CodeOffset` of the code that states this allocation.
            let past = sub.next_ip().saturating_sub(ip);
            let bound = info.codes.iter().any(|code| match *code {
                UnwindCode::AllocLarge { offset, size: s }
                | UnwindCode::AllocSmall { offset, size: s } => {
                    u64::from(offset) == past && u64::from(s) == size
                }
                _ => false,
            });
            if !bound {
                continue;
            }
            let at = u32::try_from(call.ip().saturating_sub(base)).unwrap_or(u32::MAX);
            out.sites.push(Site {
                shape: if size < LARGE_N {
                    AnchorShape::SmallN
                } else {
                    AnchorShape::AllocLarge
                },
                family: Family::Balanced,
                at,
                target,
                size: Some(size),
            });
        }
    }
    let mut handlers: Vec<(u32, u32)> = handlers.into_iter().collect();
    handlers.sort_unstable();
    out.handlers = handlers;
    Ok(())
}

/// The end of the bytes `image` holds in `[start, end)` (the end of the
/// last present piece there), or `None` when it holds none: past it is zero
/// fill, which holds no anchor.
fn held_end(image: &PeImage, start: u32, end: u32) -> Option<u32> {
    image
        .image()
        .runs(start as usize..end as usize)
        .last()
        .and_then(|(rva, bytes)| u32::try_from(rva + bytes.len()).ok())
}

/// The linear pass: every run between two starts, decoded once; with the
/// x86 prefilter ([`SiteFilter`]), each run only as far as a site can end
/// in it.
fn linear(
    image: &PeImage,
    known: &[u32],
    pass: &Pass,
    checkpoint: &Checkpoint<'_>,
    out: &mut Scan,
) -> Result<(), Cancelled> {
    let executable = |s: &&crate::pe_image::MappedSection| {
        s.characteristics & (pe::IMAGE_SCN_MEM_EXECUTE.0 | pe::IMAGE_SCN_CNT_CODE.0) != 0
    };
    let sections: Vec<&crate::pe_image::MappedSection> =
        image.sections().iter().filter(executable).collect();
    // A section's first byte is an entry only when the map holds a start
    // there; any other start is one.
    let known_starts: HashSet<u32> = known.iter().copied().collect();
    let mut starts: Vec<u32> = sections.iter().map(|s| s.rva).collect();
    starts.extend_from_slice(known);
    starts.sort_unstable();
    starts.dedup();
    let mut stride = checkpoint.stride(PER_DECODED_KIB);
    // Every run is charged to the byte budget whether the prefilter lets it
    // be decoded or not, so the budget, and where it stops, are the whole
    // sweep's.
    for (i, &start) in starts.iter().enumerate() {
        let Some(section) = sections
            .iter()
            .find(|s| start >= s.rva && start < s.end_rva())
        else {
            continue;
        };
        let end = starts
            .get(i + 1)
            .map_or(section.end_rva(), |&next| next.min(section.end_rva()));
        // Only the bytes the image holds: the zero fill past a section's
        // raw data holds no anchor (task R22 S4, a fuzz finding: a 600-byte
        // file declared a section the scan read whole).
        let Some(end) = held_end(image, start, end) else {
            continue;
        };
        if end <= start {
            continue;
        }
        let len = u64::from(end - start);
        let Some(total) = out
            .decoded
            .checked_add(len)
            .filter(|t| *t <= pass.max_bytes)
        else {
            out.capped = true;
            break;
        };
        out.decoded = total;
        if stride.tick_by(u32::try_from(len.div_ceil(1024)).unwrap_or(u32::MAX)) {
            return Err(Cancelled);
        }
        let Some(bytes) = crate::work_meter::image(image).get(start as usize..end as usize) else {
            continue;
        };
        let limit = match pass.filter {
            None => Some(bytes.len()),
            Some(filter) => site_limit_x86(&bytes, filter, known_starts.contains(&start)),
        };
        if let Some(limit) = limit {
            decode_run(image, start, &bytes, limit, &known_starts, pass, out);
        }
    }
    Ok(())
}

/// Decode one run, `bytes` from `start`, through the shapes, up to the
/// first instruction that ends at or past `limit` bytes in when `limit` is
/// short of the run ([`site_limit_x86`]): past it no site can be.
fn decode_run(
    image: &PeImage,
    start: u32,
    bytes: &[u8],
    limit: usize,
    known_starts: &HashSet<u32>,
    pass: &Pass,
    out: &mut Scan,
) {
    let (cookie_va, wide) = (pass.cookie_va, pass.wide);
    let base = image.base();
    let bitness = if wide { 64 } else { 32 };
    let ip = base.saturating_add(u64::from(start));
    let stop = ip.saturating_add(limit as u64);
    let mut decoder = Decoder::with_ip(bitness, bytes, ip, DecoderOptions::NONE);
    let mut state = RunState {
        at_entry: known_starts.contains(&start),
        entry_ip: known_starts.contains(&start).then_some(ip),
        after_break: known_starts.contains(&start),
        ..RunState::default()
    };
    let mut instruction = Instruction::default();
    while decoder.can_decode() {
        crate::work_meter::decode_out(&mut decoder, &mut instruction);
        if state.after_break
            && pass.collect_entries
            && !ends_straight_line(&instruction)
            && let Ok(rva) = u32::try_from(instruction.ip() - base)
        {
            out.entries.push(rva);
        }
        step(&mut state, &instruction, base, wide, cookie_va, out);
        state.at_entry = false;
        state.after_break = ends_straight_line(&instruction);
        // Past the limit no site ends, and the pair `finish` judges cannot
        // be one: its `call` would end inside the limit, with the next
        // instruction read.
        if limit < bytes.len() && instruction.next_ip() >= stop {
            break;
        }
    }
    finish(&state, base, wide, out);
}

/// One instruction of the linear pass.
fn step(
    state: &mut RunState,
    instruction: &Instruction,
    base: u64,
    wide: bool,
    cookie_va: Option<u64>,
    out: &mut Scan,
) {
    // The x86 probe shapes: `mov eax,N; call X` (two back), then this one.
    if !wide {
        probe_shape(state, Some(instruction), base, out);
    }
    cookie_step(state, instruction, base, cookie_va, out);
    // `push ebp; mov ebp, esp`, or `push ebp; lea ebp, [esp + d]` (MSVC's
    // EH frame under `/O2`, whose frame pointer sits below the locals);
    // the x64 spellings are harmless there.
    if let Some(&(previous, _)) = state.recent.last()
        && previous.mnemonic() == Mnemonic::Push
        && previous.op0_kind() == OpKind::Register
        && matches!(previous.op0_register(), Register::EBP | Register::RBP)
        && sets_frame_pointer(instruction)
    {
        state.frame_end = Some(instruction.next_ip());
    }
    if state.recent.len() == 3 {
        state.recent.remove(0);
    }
    state.recent.push((*instruction, state.at_entry));
}

/// The end of a run: a `mov eax,N; call X` pair that is its last two
/// instructions is judged with no `sub esp, eax` after it (review M9).
fn finish(state: &RunState, base: u64, wide: bool, out: &mut Scan) {
    if !wide {
        probe_shape(state, None, base, out);
    }
}

/// The x86 probe shapes over the last two instructions read, `mov eax,N;
/// call X`, and `next`, the one after them (`None` at a run's end): a
/// site when the `mov` lies in a prologue window (module doc).
fn probe_shape(state: &RunState, next: Option<&Instruction>, base: u64, out: &mut Scan) {
    let n = state.recent.len();
    if n < 2 {
        return;
    }
    let (mov, mov_at_entry) = state.recent[n - 2];
    let (call, _) = state.recent[n - 1];
    let (Some(size), Some(target)) = (is_mov_eax_imm(&mov), call_target(&call, base)) else {
        return;
    };
    let within = |from: Option<u64>| {
        from.is_some_and(|from| mov.ip() >= from && mov.ip() < from + u64::from(FRAME_WINDOW))
    };
    let in_window = mov_at_entry || within(state.frame_end) || within(state.entry_ip);
    if !in_window || size == 0 || size >= ALLOCA_N_END {
        return;
    }
    let then_sub = next.is_some_and(|i| is_sub_sp_ax(i, false));
    // `N % 4 == 0` is the alloca shape's filter only (design §4.1, review
    // M10): a probe followed by `sub esp, eax`, or a small one, may take
    // any size.
    if !then_sub && size >= LARGE_N && !size.is_multiple_of(4) {
        return;
    }
    let (shape, family) = match (then_sub, size < LARGE_N) {
        (true, false) => (AnchorShape::ProbeThenSub, Family::Balanced),
        (true, true) => (AnchorShape::SmallN, Family::Balanced),
        (false, false) => (AnchorShape::AllocaNoSub, Family::Alloca),
        (false, true) => (AnchorShape::SmallN, Family::Alloca),
    };
    out.sites.push(Site {
        shape,
        family,
        at: u32::try_from(call.ip().saturating_sub(base)).unwrap_or(u32::MAX),
        target,
        size: Some(size),
    });
}

/// The cookie pairing (module doc).
fn cookie_step(
    state: &mut RunState,
    instruction: &Instruction,
    base: u64,
    cookie_va: Option<u64>,
    out: &mut Scan,
) {
    // Age every pending step; a step too old is dropped.
    let age = |pending: &mut Option<(Register, u8)>, limit: u8| {
        if let Some((register, n)) = *pending {
            *pending = (n < limit).then_some((register, n + 1));
        }
    };
    // The prologue: read the global, `xor` it, store it.
    if let Some((register, _)) = state.cookie_xored
        && instruction.mnemonic() == Mnemonic::Mov
        && instruction.op1_kind() == OpKind::Register
        && instruction.op1_register() == register
        && let Some(slot) = slot_of(instruction, 0)
    {
        state.slots.insert(slot);
        state.cookie_xored = None;
    }
    if let Some((register, _)) = state.cookie_read
        && xor_with_frame(instruction) == Some(register)
    {
        state.cookie_xored = Some((register, 0));
        state.cookie_read = None;
    }
    if let Some(cookie) = cookie_va
        && instruction.mnemonic() == Mnemonic::Mov
        && instruction.op0_kind() == OpKind::Register
        && fixed_address(instruction, 1) == Some(cookie)
    {
        state.cookie_read = Some((instruction.op0_register(), 0));
    }
    // The epilogue: load the slot into `rcx`/`ecx`, `xor`, `call`.
    if state.slot_xored {
        state.slot_xored = false;
        if let Some(target) = call_target(instruction, base) {
            out.sites.push(Site {
                shape: AnchorShape::CookieSlot,
                family: Family::Cookie,
                at: u32::try_from(instruction.ip().saturating_sub(base)).unwrap_or(u32::MAX),
                target,
                size: None,
            });
        }
    }
    if let Some(((register, displacement), popped, n)) = state.slot_loaded {
        if matches!(
            xor_with_frame(instruction),
            Some(Register::RCX | Register::ECX)
        ) {
            // The slot as the prologue named it: a `pop` between the load
            // and the `xor` moved the stack pointer it was named from.
            let named = if matches!(register, Register::RSP | Register::ESP) {
                (register, displacement - popped)
            } else {
                (register, displacement)
            };
            state.slot_xored = state.slots.contains(&named);
            state.slot_loaded = None;
        } else if instruction.mnemonic() == Mnemonic::Pop
            && !matches!(instruction.op0_register(), Register::RCX | Register::ECX)
        {
            state.slot_loaded = (n < 4).then_some((
                (register, displacement),
                popped + i64::from(instruction.stack_pointer_increment()),
                n + 1,
            ));
        } else {
            // Anything else between the load and the `xor` ends the shape.
            state.slot_loaded = None;
        }
    }
    if !state.slots.is_empty()
        && instruction.mnemonic() == Mnemonic::Mov
        && instruction.op0_kind() == OpKind::Register
        && matches!(instruction.op0_register(), Register::RCX | Register::ECX)
        && let Some(slot) = slot_of(instruction, 1)
    {
        state.slot_loaded = Some((slot, 0, 0));
    }
    age(&mut state.cookie_read, 3);
    age(&mut state.cookie_xored, 3);
}

#[cfg(test)]
mod tests;
