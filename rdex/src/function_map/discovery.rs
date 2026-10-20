//! Function discovery from the code and the relocations — wave 6 task 11b.
//! See the parent module's "Discovery" section for what each source is, the
//! rule that keeps it free of false starts, and what was measured.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::hash::BuildHasherDefault;
use std::ops::Range;

use iced_x86::{Decoder, DecoderOptions, FlowControl, Instruction, Mnemonic, OpKind};

use crate::cancel::{self, Checkpoint};
use crate::limits::{
    MAX_DISCOVERY_DECODE_BYTES_PER_IMAGE, MAX_FUNCTION_CANDIDATES, MAX_FUNCTION_DECODE_BYTES,
    MAX_PDATA_FILLER_RUN,
};
use crate::pe_image::PeImage;
use crate::pe_relocations::{IMAGE_REL_BASED_DIR64, relocation_blocks};

/// The image's decode budget and what spending it cost.
pub(crate) struct Budget {
    left: u64,
    /// The byte ceiling this budget started with, for the message.
    pub byte_limit: u64,
    /// The candidate ceiling.
    pub candidate_limit: usize,
    /// Bytes decoded, for the summary.
    pub decoded: u64,
    /// Walks cut at [`MAX_FUNCTION_DECODE_BYTES`].
    pub long_walks: usize,
    /// Walks not made (or cut) because the image budget was spent.
    pub walks_not_made: usize,
    /// Whether [`MAX_FUNCTION_CANDIDATES`] was reached.
    pub candidates_capped: bool,
    /// `.pdata` entries whose filler decode ([`pdata_start`]) the budget
    /// could not pay for, and which were therefore taken to hold code.
    pub filler_scans_cut: usize,
    /// Whether the byte limit is the image's proportional one (`4 × code +
    /// 1 MiB`) rather than the registry's ceiling — for the message.
    pub proportional: bool,
}

impl Budget {
    /// The budget for `image`: [`MAX_DISCOVERY_DECODE_BYTES_PER_IMAGE`], or
    /// `4 × the image's executable bytes + 1 MiB` when that is smaller
    /// (review I2: a walk per `.pdata` range, each over the same bytes,
    /// made the work the ranges' sum, not the code's size — 268,435,456
    /// bytes, 63 s release, from a 1.1 MiB image). An honest image decodes
    /// about its code once (`vectre.exe`: 4.94 MB for about 5 MB of
    /// `.text`, measured), so four times leaves it room.
    pub(crate) fn for_image(image: &PeImage) -> Self {
        let code: u64 = image
            .sections()
            .iter()
            .filter(|s| image.is_code_rva(s.rva))
            .map(|s| u64::from(s.virtual_size.max(s.raw_size)))
            .sum();
        let proportional = code.saturating_mul(4).saturating_add(1 << 20);
        let mut budget = Self::with_limits(
            proportional.min(MAX_DISCOVERY_DECODE_BYTES_PER_IMAGE),
            MAX_FUNCTION_CANDIDATES,
        );
        budget.proportional = proportional < MAX_DISCOVERY_DECODE_BYTES_PER_IMAGE;
        budget
    }

    /// A budget of `bytes` decoded and `candidates` held — the registry's
    /// ceilings, small ones in the ceilings' tests; [`for_image`](Self::for_image) for a map.
    pub(crate) fn with_limits(bytes: u64, candidates: usize) -> Self {
        Budget {
            left: bytes,
            byte_limit: bytes,
            candidate_limit: candidates,
            proportional: false,
            decoded: 0,
            long_walks: 0,
            walks_not_made: 0,
            candidates_capped: false,
            filler_scans_cut: 0,
        }
    }

    fn spent(&self) -> bool {
        self.left == 0
    }

    /// Charge `len` bytes; `false` when the budget cannot pay.
    fn charge(&mut self, len: u64) -> bool {
        if self.left < len {
            self.left = 0;
            return false;
        }
        self.left -= len;
        self.decoded += len;
        true
    }
}

/// Decode one instruction at `rva`, bounded by `end` (exclusive) and the
/// image. `None` for an invalid instruction or one that would cross `end`.
fn decode_at(image: &PeImage, bitness: u32, rva: u32, end: u32) -> Option<Instruction> {
    let bytes = image.image();
    let start = rva as usize;
    // An instruction is at most 15 bytes: the decoder is handed no more,
    // borrowed from the image's run or copied across the edge of one.
    let end = (end as usize)
        .min(bytes.len())
        .min(start.saturating_add(LONGEST_INSTRUCTION));
    let slice = bytes.get(start..end)?;
    if slice.is_empty() {
        return None;
    }
    let ip = image.base().checked_add(u64::from(rva))?;
    let mut decoder = Decoder::with_ip(bitness, &slice, ip, DecoderOptions::NONE);
    let instruction = decoder.decode();
    (!instruction.is_invalid()).then_some(instruction)
}

/// [`decode_at`] through `decoder`, which reads the bytes of a range from
/// its first, `start`, to its end or the image's: the instruction at `rva`,
/// `None` for an invalid one or none left (task R39).
fn decode_in(decoder: &mut Decoder<'_>, base: u64, start: u32, rva: u32) -> Option<Instruction> {
    let position = rva.checked_sub(start)? as usize;
    decoder.set_position(position).ok()?;
    decoder.set_ip(base.checked_add(u64::from(rva))?);
    if !decoder.can_decode() {
        return None;
    }
    let instruction = decoder.decode();
    (!instruction.is_invalid()).then_some(instruction)
}

/// The longest x86 instruction, in bytes.
const LONGEST_INSTRUCTION: usize = 15;

/// The RVA of a near branch's target, when it lies inside the image.
fn near_target(image: &PeImage, instruction: &Instruction) -> Option<u32> {
    if !matches!(
        instruction.op0_kind(),
        OpKind::NearBranch64 | OpKind::NearBranch32 | OpKind::NearBranch16
    ) {
        return None;
    }
    instruction
        .near_branch_target()
        .checked_sub(image.base())
        .filter(|rva| *rva < image.size_of_image())
        .and_then(|rva| u32::try_from(rva).ok())
}

// ===========================================================================
// x64: where a `.pdata` primary's code actually begins
// ===========================================================================

/// `int3` — the byte a linker writes between functions so that a stray branch
/// traps. It is also, rarely, a function's real first instruction: `ntdll.dll`
/// x64's `DbgBreakPoint` is `int3; ret`, and `.pdata` names it.
const INT3: u8 = 0xCC;

/// The alignment an `int3` run must end on for [`pdata_start`] to call it
/// alignment filler (task PAD fix round 1, m5): all 655 runs measured on
/// Chromium x64 end on a 16-byte boundary, which is MSVC's and lld's function
/// alignment on x64.
const FILLER_ALIGNMENT: u32 = 16;

/// Where the code of a primary `RUNTIME_FUNCTION` begins — the answer of
/// [`pdata_start`] (public since task FACADE3, VectRE request R15).
///
/// `#[non_exhaustive]`, and so is [`AfterFiller`](Self::AfterFiller): only
/// [`pdata_start`] builds one, a match needs a `_` arm, and a later kind of
/// start or a field on the moved one is not a break.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum PdataStart {
    /// `BeginAddress` is the start, as read: its byte is not `int3`, or it
    /// is an `int3` that is not alignment filler.
    AtBegin,
    /// `BeginAddress` is `filler` bytes of `int3` padding up to a 16-byte
    /// boundary, and the first byte after them, `start`, is the start.
    #[non_exhaustive]
    AfterFiller {
        /// The RVA of the first non-`int3` byte of the entry.
        start: u32,
        /// How many `int3` bytes `BeginAddress` began with (`start - begin`).
        filler: u32,
    },
    /// `begin..end` is filler from end to end — `int3`, and any `nop`s among
    /// it — so the entry holds no instruction that does anything but trap or
    /// fall out of the entry, and there is nothing to move the start to.
    AllFiller,
}

/// Where the code of the primary `RUNTIME_FUNCTION` `begin..end` begins
/// (wave 6 task PAD, defect D1 of task 11d) — the rule
/// [`FunctionMap`](crate::function_map::FunctionMap) applies to every x64
/// `.pdata` primary, as a pure function (public since task FACADE3, VectRE
/// request R15, so the rule is one on both sides and a consumer holds no
/// copy of it).
///
/// `BeginAddress` itself, unless the byte there is `0xcc` **and** the `int3`
/// run it opens is alignment filler: the run ends on a 16-byte boundary
/// (`FILLER_ALIGNMENT`) that is *more* aligned than `BeginAddress` (more
/// trailing zero bits). Padding exists only to reach an alignment the address
/// before it did not have, so a run that ends somewhere no more aligned than
/// where it began is not padding — it is an `int3` the function executes. The
/// start is then the first byte after the run, and the extent stays exactly
/// what the table holds.
///
/// Both halves are measured, not assumed:
///
/// * Chromium x64: 658 primaries begin at `0xcc`. 655 are four bytes of
///   `int3` from a 4-byte-aligned `BeginAddress` to a 16-byte boundary
///   (`0x090a99bc` → `0x090a99c0`), and move. The other three hold no code
///   ([`PdataStart::AllFiller`]): one is `int3` for all its eight bytes, and
///   two are `cc cc cc cc cc 90 66 90` end to end.
/// * `ntdll.dll` x64 (this host, 2026-09-23): `DbgBreakPoint`,
///   `DbgUserBreakPoint` and `DbgBreakPointWithStatus` are each `int3; ret`
///   at a 16-byte boundary with a two-byte entry of their own. The run ends
///   at `…1`, less aligned than `…0`, so they stay where the table put them.
///   A rule that moved every `int3` begin (this task's first cut) moved all
///   three off their first instruction.
///
/// **The rule starts at `int3` and nowhere else.** `0x90`, `66 90` and the
/// `0f 1f` multi-byte NOPs are filler too, but they are also legal first
/// instructions, and MSVC's `/hotpatch` puts one at the top of a function on
/// purpose. Measured over the FuncPEval corpus (Chromium x64 and x86, 68
/// MSVC ByteWeight x64 images): **no** `.pdata` primary anywhere in it begins
/// at a NOP, and **46** ground-truth function starts do. A `nop` is counted
/// as filler only inside an entry that begins at `int3`, and only to find an
/// entry with no code at all.
///
/// # Contract
///
/// * **Input.** `code` is the image's bytes **from RVA `begin` on**
///   (`code[0]` is the byte at `begin`); `begin..end` is the entry as the
///   table holds it (`BeginAddress..EndAddress`); `is_64_bit` is the
///   decoder's width for the `nop` scan. Pass the whole entry, or more (the
///   rest of the image is fine). With fewer bytes the image is taken to end
///   where `code` ends, which is what the map does with an entry that runs
///   past its image: an `int3` run that reaches the end of `code` inside the
///   entry is [`PdataStart::AllFiller`], and a `nop` scan that would read
///   past it answers "code" (so a caller that wants the decode bounded
///   passes a window; one of at least [`MAX_PDATA_FILLER_RUN`] + 1 bytes
///   leaves every other answer as the whole entry's).
/// * **The answer.** [`PdataStart::AtBegin`]: the function starts at
///   `begin`. [`PdataStart::AfterFiller`] `{ start, filler }`: it starts at
///   `start`, `filler` bytes of `int3` after `begin`; its extent is still
///   `begin..end`. [`PdataStart::AllFiller`]: the entry holds no code.
/// * **Pure and total.** The same inputs give the same answer; nothing is
///   allocated; no input panics (an empty `code`, `end <= begin`, an `end`
///   past `code` are all answered).
/// * **What the map does with it** (`FunctionMap::of` and every builder):
///   a primary's [`Function::start`](crate::function_map::Function::start)
///   is `begin` for `AtBegin` and `start` for `AfterFiller`, with the extent
///   `begin..end` either way; every moved entry and every `AllFiller` one
///   is named in a `PE0116` note (`pdata-begin-in-filler`), and an
///   address in its filler symbolizes as `<function>$filler_<VA>`, not as
///   the function's `+0`. An `AllFiller` primary is not listed as a
///   function, unless a chained fragment is joined to it. Pinned against the
///   map by `rdex/tests/facts_reexports_test.rs`: in every build on a
///   fixture that carries each answer (an `AllFiller` entry of `int3` alone
///   and one of `int3` then `nop`s, so the `nop` scan is pinned too) and on
///   the shipped x64 images of the R1 corpus, and in release builds on the
///   host's Chromium image.
/// * **The one difference from the map:** the map charges the `nop` decode
///   to the image's discovery budget, and an entry the budget cannot pay for
///   is taken to hold code (counted in `PE0115`); this function has no
///   budget and decodes to `end`.
///
/// **What it costs:** at most [`MAX_PDATA_FILLER_RUN`] bytes of `int3` read,
/// then — only when a byte other than `int3` follows the run inside the
/// entry — one decode per instruction up to the first that
/// is neither `int3` nor `nop`, never past `end` or the end of `code`. An
/// honest entry pays one instruction there. **The worst case is linear in
/// `end - begin`, with no cap:** an entry that opens with `int3` in front
/// of a `nop` sled running to `end` is decoded to `end`, and a hostile table
/// of many such entries costs the sum of their lengths. The map bounds this
/// with its budget; a caller facing untrusted `.pdata` bounds it by passing
/// a window rather than the whole entry — the entry's first bytes, at least
/// `MAX_PDATA_FILLER_RUN + 1` of them (VectRE keeps 256) — which caps the
/// decode at the window's length and leaves every answer the whole entry's
/// except an entry longer than the window that is filler end to end
/// (`AllFiller` with the whole entry, code with the window).
pub fn pdata_start(code: &[u8], begin: u32, end: u32, is_64_bit: bool) -> PdataStart {
    let read = |offset: usize, into: &mut [u8]| {
        into.copy_from_slice(&code[offset..offset + into.len()]);
    };
    let code = Code {
        len: code.len(),
        read: &read,
    };
    pdata_start_in(&code, begin, end, is_64_bit, 0, &mut |_| true)
}

/// The bytes [`pdata_start`]'s rule reads, from `begin` on: `len` of them,
/// read into the caller's buffer on demand (task FUZZ-F1) — a slice, or a
/// [`PeImage`]'s sparse image, which is not one.
struct Code<'c> {
    /// How many bytes there are from `begin` on.
    len: usize,
    /// Fill the buffer with the bytes at an offset from `begin`, inside
    /// `len`.
    read: &'c dyn Fn(usize, &mut [u8]),
}

impl Code<'_> {
    fn byte(&self, offset: usize) -> Option<u8> {
        (offset < self.len).then(|| {
            let mut byte = [0u8];
            (self.read)(offset, &mut byte);
            byte[0]
        })
    }
}

/// [`pdata_start`] on `image`, the decode of the `nop`s after the run charged
/// to the image's discovery `budget` (fix round 1 of task PAD, I1) — the
/// same budget the call walk spends, which names itself in `PE0115` when it
/// runs out. An entry the budget cannot pay for is taken to hold code and
/// counted in [`Budget::filler_scans_cut`].
pub(super) fn pdata_start_charged(
    image: &PeImage,
    begin: u32,
    end: u32,
    budget: &mut Budget,
) -> PdataStart {
    let bytes = image.image();
    let from = begin as usize;
    let read = |offset: usize, into: &mut [u8]| {
        bytes.copy_into(from + offset, into);
    };
    let code = Code {
        len: bytes.len().saturating_sub(from),
        read: &read,
    };
    pdata_start_in(
        &code,
        begin,
        end,
        image.is_64_bit(),
        image.base(),
        &mut |bytes| {
            if budget.charge(bytes) {
                true
            } else {
                budget.filler_scans_cut += 1;
                false
            }
        },
    )
}

/// The rule, over the bytes from `begin` on; `charge` pays for each decoded
/// instruction's length and says whether it could; `base` only sets the
/// decoder's instruction pointer.
fn pdata_start_in(
    code: &Code<'_>,
    begin: u32,
    end: u32,
    is_64_bit: bool,
    base: u64,
    charge: &mut dyn FnMut(u64) -> bool,
) -> PdataStart {
    let byte_at = |rva: u32| {
        rva.checked_sub(begin)
            .and_then(|offset| code.byte(offset as usize))
    };
    if code.byte(0) != Some(INT3) {
        return PdataStart::AtBegin;
    }
    let ceiling = begin.saturating_add(MAX_PDATA_FILLER_RUN).min(end);
    let mut at = begin;
    while at < ceiling && byte_at(at) == Some(INT3) {
        at += 1;
    }
    if at == end {
        // `int3` from `BeginAddress` to `EndAddress`, inside the ceiling.
        return PdataStart::AllFiller;
    }
    match byte_at(at) {
        // Past the image: the entry describes bytes that are not there.
        None => return PdataStart::AllFiller,
        // Still `int3` at the ceiling: not alignment filler by any
        // measurement, so the table's word stands.
        Some(INT3) => return PdataStart::AtBegin,
        Some(_) => {}
    }
    if nops_to_end(code, begin, at, end, is_64_bit, base, charge) {
        return PdataStart::AllFiller;
    }
    if at.is_multiple_of(FILLER_ALIGNMENT) && at.trailing_zeros() > begin.trailing_zeros() {
        PdataStart::AfterFiller {
            start: at,
            filler: at - begin,
        }
    } else {
        PdataStart::AtBegin
    }
}

/// Whether every instruction of `from..end` is an `int3` or a `nop`, each
/// decoded instruction's length handed to `charge`. Bytes that do not
/// decode, an instruction that runs past `end`, a range `code` (the bytes
/// from `begin` on) does not hold, or a `charge` that cannot pay are all "not
/// filler": the entry is taken to hold code.
fn nops_to_end(
    code: &Code<'_>,
    begin: u32,
    from: u32,
    end: u32,
    is_64_bit: bool,
    base: u64,
    charge: &mut dyn FnMut(u64) -> bool,
) -> bool {
    if from >= end || from < begin {
        return false;
    }
    let (low, high) = ((from - begin) as usize, (end - begin) as usize);
    if high > code.len {
        return false;
    }
    let bitness = if is_64_bit { 64 } else { 32 };
    // One instruction at a time, each from a window of at most 15 bytes
    // ending no later than `end`: what one decoder over `low..high` decodes,
    // without the range held whole (task FUZZ-F1).
    let mut window = [0u8; LONGEST_INSTRUCTION];
    let mut at = low;
    while at < high {
        let len = LONGEST_INSTRUCTION.min(high - at);
        (code.read)(at, &mut window[..len]);
        let ip = base.wrapping_add(u64::from(begin) + at as u64);
        let instruction =
            Decoder::with_ip(bitness, &window[..len], ip, DecoderOptions::NONE).decode();
        if !charge(instruction.len() as u64) {
            return false;
        }
        if instruction.is_invalid()
            || !matches!(instruction.mnemonic(), Mnemonic::Int3 | Mnemonic::Nop)
        {
            return false;
        }
        at += instruction.len();
    }
    true
}

// ===========================================================================
// x64: the direct calls inside `.pdata`'s extents
// ===========================================================================

/// Every `.pdata` function's ranges — its extent and its chained fragments,
/// each function's sorted by start and without empty ranges — in one flat
/// list (task R8: a list per function was half a million allocations on
/// Chromium x64, and freeing them alone held a cancelled build 10 ms).
pub(super) struct FunctionRanges {
    ranges: Vec<Range<u32>>,
    /// Function `i` is `ranges[bounds[i]..bounds[i + 1]]`.
    bounds: Vec<usize>,
}

impl FunctionRanges {
    pub(super) fn with_capacity(functions: usize) -> Self {
        let mut bounds = Vec::with_capacity(functions + 1);
        bounds.push(0);
        FunctionRanges {
            ranges: Vec::with_capacity(functions),
            bounds,
        }
    }

    /// One more function: `ranges`, sorted by start, the empty ones left out.
    pub(super) fn push(&mut self, ranges: impl IntoIterator<Item = Range<u32>>) {
        let first = self.ranges.len();
        self.ranges
            .extend(ranges.into_iter().filter(|r| r.start < r.end));
        self.ranges[first..].sort_by_key(|r| r.start);
        self.bounds.push(self.ranges.len());
    }

    pub(super) fn len(&self) -> usize {
        self.bounds.len() - 1
    }

    fn get(&self, index: usize) -> &[Range<u32>] {
        &self.ranges[self.bounds[index]..self.bounds[index + 1]]
    }
}

/// Every `call rel32` target the walk of each function's `.pdata` ranges
/// reaches (target → the lowest call site), for the functions `functions`
/// lists — each one's primary extent and chained fragments, sorted.
///
/// The walk starts at every range's first byte and follows the fall-through,
/// conditional branches and unconditional jumps whose target is inside one
/// of the function's ranges; a jump out of them ends the path (a tail jump,
/// never followed and never a start); `ret`, an indirect jump, an interrupt
/// and an invalid or `ud2` instruction end it too. A call is recorded and
/// not followed. So only bytes the function's own control flow reaches from
/// its entry are decoded — data a compiler placed inside an extent (a jump
/// table after the `jmp` that reads it) is not read as code.
///
/// Asks `checkpoint` by the bytes the walks decode — once per
/// [`cancel::PER_DECODED_KIB`] KiB, a function counting at least 1 KiB and
/// every instruction its length, asked *inside* a walk — so a run of the
/// largest functions asks as often as a run of the smallest (fix round 2:
/// the stride was four walks per ask, and four of Chromium x64's largest
/// bodies — a walk decodes up to `MAX_FUNCTION_DECODE_BYTES` — held the
/// probe off for 138 ms on a loaded host). A cancelled walk returns what it
/// found so far, which the build refuses.
pub(super) fn call_targets(
    image: &PeImage,
    functions: &FunctionRanges,
    budget: &mut Budget,
    checkpoint: &Checkpoint<'_>,
) -> BTreeMap<u32, u32> {
    #[cfg(feature = "parallel")]
    {
        call_targets_ahead(functions, budget, checkpoint, &|chunk, cap| {
            use rayon::prelude::*;
            chunk
                .into_par_iter()
                .map_init(WalkScratch::default, |scratch, index| {
                    trace_walk(image, functions.get(index), cap, scratch)
                })
                .collect()
        })
    }
    #[cfg(not(feature = "parallel"))]
    {
        call_targets_in_order(image, functions, budget, checkpoint)
    }
}

/// [`call_targets`] one walk after another, each charged and ticked as it
/// decodes.
#[cfg_attr(
    all(feature = "parallel", not(test)),
    expect(dead_code, reason = "under `parallel` the walks are recorded ahead")
)]
fn call_targets_in_order(
    image: &PeImage,
    functions: &FunctionRanges,
    budget: &mut Budget,
    checkpoint: &Checkpoint<'_>,
) -> BTreeMap<u32, u32> {
    let mut targets: BTreeMap<u32, u32> = BTreeMap::new();
    let mut stride = checkpoint.stride(cancel::PER_DECODED_KIB << 10);
    let mut scratch = WalkScratch::default();
    for index in 0..functions.len() {
        if stride.tick_by(1 << 10) {
            break;
        }
        let ranges = functions.get(index);
        if budget.spent() {
            budget.walks_not_made += functions.len() - index;
            break;
        }
        if walk_extent(
            image,
            ranges,
            budget,
            &mut targets,
            &mut stride,
            &mut scratch,
        ) {
            break;
        }
    }
    targets
}

/// What one function's walk keeps between functions, so that a walk
/// allocates nothing once the first few have sized it (task R39: a fresh
/// `HashSet` and `Vec` per function, and SipHash over every instruction's
/// RVA, were a quarter of the map's build on `mshtml.dll`).
#[derive(Default)]
struct WalkScratch {
    /// The RVAs this walk decoded.
    visited: HashSet<u32, BuildHasherDefault<RvaHasher>>,
    /// The branch targets still to walk.
    pending: Vec<u32>,
}

impl WalkScratch {
    /// Emptied for the next walk. A set a large function grew is dropped
    /// rather than cleared: clearing costs its capacity, and every later
    /// function would pay for the largest one's.
    fn reset(&mut self) {
        if self.visited.capacity() > WALK_SET_KEPT {
            self.visited = HashSet::default();
        } else {
            self.visited.clear();
        }
        self.pending.clear();
    }
}

/// The largest `visited` capacity a walk hands on to the next one.
const WALK_SET_KEPT: usize = 4096;

/// The hash of an RVA in the walk's `visited` set: the 64-bit finaliser of
/// MurmurHash3, a full avalanche of the key's bits — set membership needs
/// no keyed hash (the keys are the image's own instruction addresses, at
/// most [`MAX_FUNCTION_DECODE_BYTES`] of them per walk), and SipHash cost
/// more than the decode it guarded.
#[derive(Default)]
struct RvaHasher(u64);

impl std::hash::Hasher for RvaHasher {
    fn finish(&self) -> u64 {
        self.0
    }

    fn write(&mut self, bytes: &[u8]) {
        for &byte in bytes {
            self.0 = fmix64((self.0 << 8) | u64::from(byte));
        }
    }

    fn write_u32(&mut self, value: u32) {
        self.0 = fmix64(self.0 ^ u64::from(value));
    }
}

/// MurmurHash3's `fmix64`.
fn fmix64(mut x: u64) -> u64 {
    x ^= x >> 33;
    x = x.wrapping_mul(0xff51_afd7_ed55_8ccd);
    x ^= x >> 33;
    x = x.wrapping_mul(0xc4ce_b9fe_1a85_ec53);
    x ^ (x >> 33)
}

/// One function's walk — see [`call_targets`]; `true` when `stride` said
/// the call is cancelled.
///
/// Each range's bytes are borrowed from the image once and decoded by one
/// decoder moved from instruction to instruction (task R39: a decoder and a
/// lookup of the image's stored runs per instruction were two fifths of the
/// map's build). The bytes decoded are [`decode_at`]'s: an instruction is at
/// most 15 bytes, so a decoder over the whole range reads at an address
/// exactly what one handed the next 15 bytes of it reads. A range the image
/// does not hold in one stored run (one that crosses zero fill or a gap) is
/// decoded through [`decode_at`], as before.
fn walk_extent(
    image: &PeImage,
    ranges: &[Range<u32>],
    budget: &mut Budget,
    targets: &mut BTreeMap<u32, u32>,
    stride: &mut cancel::Stride<'_, '_>,
    scratch: &mut WalkScratch,
) -> bool {
    scratch.reset();
    let range_index = |rva: u32| -> Option<usize> {
        let at = ranges.partition_point(|r| r.start <= rva);
        at.checked_sub(1).filter(|&i| rva < ranges[i].end)
    };
    let range_of = |rva: u32| -> Option<&Range<u32>> { range_index(rva).map(|i| &ranges[i]) };
    let bytes = image.image();
    let base = image.base();
    // The decoder over the range last decoded in, when the image lends it.
    let mut current: Option<(usize, Decoder<'_>)> = None;
    let WalkScratch { visited, pending } = scratch;
    pending.extend(ranges.iter().map(|r| r.start));
    let mut decoded_here: u64 = 0;
    while let Some(mut at) = pending.pop() {
        while let Some(index) = range_index(at) {
            let range = &ranges[index];
            if !visited.insert(at) {
                break;
            }
            if current.as_ref().is_none_or(|(i, _)| *i != index) {
                let end = (range.end as usize).min(bytes.len());
                current = bytes
                    .lend(range.start as usize..end.max(range.start as usize))
                    .and_then(|lent| {
                        let ip = base.checked_add(u64::from(range.start))?;
                        Some((index, Decoder::with_ip(64, lent, ip, DecoderOptions::NONE)))
                    });
            }
            let decoded = match &mut current {
                Some((_, decoder)) => decode_in(decoder, base, range.start, at),
                None => decode_at(image, 64, at, range.end),
            };
            let Some(instruction) = decoded else {
                break;
            };
            let len = instruction.len() as u32;
            if stride.tick_by(len) {
                return true;
            }
            if decoded_here + u64::from(len) > u64::from(MAX_FUNCTION_DECODE_BYTES) {
                budget.long_walks += 1;
                return false;
            }
            if !budget.charge(u64::from(len)) {
                budget.walks_not_made += 1;
                return false;
            }
            decoded_here += u64::from(len);
            let Some(next) = at.checked_add(len) else {
                break;
            };
            match instruction.flow_control() {
                FlowControl::Call => {
                    if let Some(target) = near_target(image, &instruction)
                        && target != next
                        && image.is_code_rva(target)
                    {
                        let site = targets.entry(target).or_insert(at);
                        *site = (*site).min(at);
                    }
                    at = next;
                }
                FlowControl::ConditionalBranch => {
                    if let Some(target) = near_target(image, &instruction)
                        && range_of(target).is_some()
                    {
                        pending.push(target);
                    }
                    at = next;
                }
                FlowControl::UnconditionalBranch => {
                    match near_target(image, &instruction).filter(|&t| range_of(t).is_some()) {
                        Some(target) => at = target,
                        None => break,
                    }
                }
                FlowControl::Next | FlowControl::IndirectCall | FlowControl::XbeginXabortXend => {
                    at = next
                }
                FlowControl::Return
                | FlowControl::IndirectBranch
                | FlowControl::Interrupt
                | FlowControl::Exception => break,
            }
        }
    }
    false
}

// ===========================================================================
// x64: the call walks decoded ahead (task R39, under `parallel`)
// ===========================================================================

/// One function's walk as [`walk_extent`] would make it, recorded instead
/// of charged: the length of every instruction it decodes, in order, and the
/// call targets with the instruction that found each. No budget is charged
/// and no checkpoint is asked here; [`replay`] does both, in the walk's
/// order, so the targets, the budget's counts and the asks are
/// [`walk_extent`]'s exactly.
#[cfg_attr(
    all(not(feature = "parallel"), not(test)),
    expect(
        dead_code,
        reason = "the walks are recorded ahead under `parallel` only"
    )
)]
struct WalkTrace {
    /// Every decoded instruction's length, in the walk's order.
    lens: Vec<u8>,
    /// `(instruction index into lens, target, call site)`, ascending.
    calls: Vec<(u32, u32, u32)>,
    /// The last instruction recorded is the one that crosses
    /// [`MAX_FUNCTION_DECODE_BYTES`]: ticked, then the walk is cut.
    cut_at_last: bool,
}

/// [`walk_extent`]'s walk, recorded ([`WalkTrace`]). `cap` is the image
/// budget left when the walk is recorded, which only falls before the walk
/// is replayed: a walk that has decoded more than `cap` bytes is one the
/// replay's budget stops at that instruction or before, so the recording
/// stops there too — the work recorded for a function is never more than
/// what the budget could still pay for.
#[cfg_attr(
    all(not(feature = "parallel"), not(test)),
    expect(
        dead_code,
        reason = "the walks are recorded ahead under `parallel` only"
    )
)]
fn trace_walk(
    image: &PeImage,
    ranges: &[Range<u32>],
    cap: u64,
    scratch: &mut WalkScratch,
) -> WalkTrace {
    let mut trace = WalkTrace {
        lens: Vec::new(),
        calls: Vec::new(),
        cut_at_last: false,
    };
    scratch.reset();
    let range_index = |rva: u32| -> Option<usize> {
        let at = ranges.partition_point(|r| r.start <= rva);
        at.checked_sub(1).filter(|&i| rva < ranges[i].end)
    };
    let range_of = |rva: u32| -> Option<&Range<u32>> { range_index(rva).map(|i| &ranges[i]) };
    let bytes = image.image();
    let base = image.base();
    let mut current: Option<(usize, Decoder<'_>)> = None;
    let WalkScratch { visited, pending } = scratch;
    pending.extend(ranges.iter().map(|r| r.start));
    let mut decoded_here: u64 = 0;
    while let Some(mut at) = pending.pop() {
        while let Some(index) = range_index(at) {
            let range = &ranges[index];
            if !visited.insert(at) {
                break;
            }
            if current.as_ref().is_none_or(|(i, _)| *i != index) {
                let end = (range.end as usize).min(bytes.len());
                current = bytes
                    .lend(range.start as usize..end.max(range.start as usize))
                    .and_then(|lent| {
                        let ip = base.checked_add(u64::from(range.start))?;
                        Some((index, Decoder::with_ip(64, lent, ip, DecoderOptions::NONE)))
                    });
            }
            let decoded = match &mut current {
                Some((_, decoder)) => decode_in(decoder, base, range.start, at),
                None => decode_at(image, 64, at, range.end),
            };
            let Some(instruction) = decoded else {
                break;
            };
            let len = instruction.len() as u32;
            trace.lens.push(len as u8);
            if decoded_here + u64::from(len) > u64::from(MAX_FUNCTION_DECODE_BYTES) {
                trace.cut_at_last = true;
                return trace;
            }
            if decoded_here + u64::from(len) > cap {
                return trace;
            }
            decoded_here += u64::from(len);
            let Some(next) = at.checked_add(len) else {
                break;
            };
            match instruction.flow_control() {
                FlowControl::Call => {
                    if let Some(target) = near_target(image, &instruction)
                        && target != next
                        && image.is_code_rva(target)
                    {
                        trace
                            .calls
                            .push(((trace.lens.len() - 1) as u32, target, at));
                    }
                    at = next;
                }
                FlowControl::ConditionalBranch => {
                    if let Some(target) = near_target(image, &instruction)
                        && range_of(target).is_some()
                    {
                        pending.push(target);
                    }
                    at = next;
                }
                FlowControl::UnconditionalBranch => {
                    match near_target(image, &instruction).filter(|&t| range_of(t).is_some()) {
                        Some(target) => at = target,
                        None => break,
                    }
                }
                FlowControl::Next | FlowControl::IndirectCall | FlowControl::XbeginXabortXend => {
                    at = next
                }
                FlowControl::Return
                | FlowControl::IndirectBranch
                | FlowControl::Interrupt
                | FlowControl::Exception => break,
            }
        }
    }
    trace
}

/// A recorded walk charged and ticked as [`walk_extent`] charges and ticks
/// it, instruction by instruction: `true` when `stride` said the call is
/// cancelled.
#[cfg_attr(
    all(not(feature = "parallel"), not(test)),
    expect(
        dead_code,
        reason = "the walks are recorded ahead under `parallel` only"
    )
)]
fn replay(
    trace: &WalkTrace,
    budget: &mut Budget,
    targets: &mut BTreeMap<u32, u32>,
    stride: &mut cancel::Stride<'_, '_>,
) -> bool {
    let mut calls = trace.calls.iter().peekable();
    let last = trace.lens.len().wrapping_sub(1);
    for (index, &len) in trace.lens.iter().enumerate() {
        let len = u32::from(len);
        if stride.tick_by(len) {
            return true;
        }
        if trace.cut_at_last && index == last {
            budget.long_walks += 1;
            return false;
        }
        if !budget.charge(u64::from(len)) {
            budget.walks_not_made += 1;
            return false;
        }
        while let Some(&&(at, target, site)) = calls.peek() {
            if at as usize != index {
                break;
            }
            let recorded = targets.entry(target).or_insert(site);
            *recorded = (*recorded).min(site);
            calls.next();
        }
    }
    false
}

/// The most walks recorded ahead of their replay at once.
#[cfg_attr(
    all(not(feature = "parallel"), not(test)),
    expect(
        dead_code,
        reason = "the walks are recorded ahead under `parallel` only"
    )
)]
const WALKS_AHEAD: usize = 1024;

/// [`call_targets`] with the walks recorded ahead, `traces` recording a run
/// of them (in parallel under `parallel`), and replayed in order. The
/// budget's left bytes bound what a run may record: each walk at most that
/// many bytes, and a run as many walks as four times the budget left pays
/// for at [`MAX_FUNCTION_DECODE_BYTES`] each — so the work recorded past
/// what the budget pays is at most four times the budget left when the
/// last run began, however the image is laid out.
#[cfg_attr(
    all(not(feature = "parallel"), not(test)),
    expect(
        dead_code,
        reason = "the walks are recorded ahead under `parallel` only"
    )
)]
fn call_targets_ahead(
    functions: &FunctionRanges,
    budget: &mut Budget,
    checkpoint: &Checkpoint<'_>,
    traces: &dyn Fn(Range<usize>, u64) -> Vec<WalkTrace>,
) -> BTreeMap<u32, u32> {
    let mut targets: BTreeMap<u32, u32> = BTreeMap::new();
    let mut stride = checkpoint.stride(cancel::PER_DECODED_KIB << 10);
    let mut index = 0;
    while index < functions.len() {
        let cap = budget.left;
        let per_walk = cap.min(u64::from(MAX_FUNCTION_DECODE_BYTES)).max(1);
        let walks = usize::try_from(cap.saturating_mul(4) / per_walk)
            .unwrap_or(WALKS_AHEAD)
            .clamp(1, WALKS_AHEAD);
        let run = index..(index + walks).min(functions.len());
        let recorded = traces(run.clone(), cap);
        for (at, trace) in run.clone().zip(&recorded) {
            if stride.tick_by(1 << 10) {
                return targets;
            }
            if budget.spent() {
                budget.walks_not_made += functions.len() - at;
                return targets;
            }
            if replay(trace, budget, &mut targets, &mut stride) {
                return targets;
            }
        }
        index = run.end;
    }
    targets
}

#[cfg(test)]
mod ahead_tests {
    use super::*;
    use crate::cancel::CancelProbe;
    use crate::function_map::test_image::{self, CODE, RDATA};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// `count` functions of `0x20` bytes, each a `call` to the next one's
    /// start, a short forward `jcc`, NOPs and a `ret`; the fourth `long`
    /// bytes (a NOP sled, for the per-walk cut).
    fn image(count: u32, long: u32) -> (PeImage, FunctionRanges) {
        let mut code = Vec::new();
        let mut entries = Vec::new();
        let mut functions = FunctionRanges::with_capacity(count as usize);
        for i in 0..count {
            let at = 0x1000 + code.len() as u32;
            let size = if i == 3 { long } else { 0x20 };
            let mut body = vec![0x90u8; size as usize];
            body[0] = 0xE8;
            let target = at + size;
            let rel = (i64::from(target) - i64::from(at + 5)) as i32;
            body[1..5].copy_from_slice(&rel.to_le_bytes());
            body[5] = 0x74; // je +2
            body[6] = 0x02;
            *body.last_mut().unwrap() = 0xC3;
            code.extend_from_slice(&body);
            entries.push((at, at + size));
            functions.push(std::iter::once(at..at + size));
        }
        code.resize(code.len().next_multiple_of(0x1000), 0xCC);
        let unwind_rva = 0x1000 + code.len() as u32;
        let mut unwind = vec![0u8; 0x10];
        unwind[..4].copy_from_slice(&[1, 0, 0, 0]);
        let entries: Vec<(u32, u32, u32)> =
            entries.iter().map(|&(b, e)| (b, e, unwind_rva)).collect();
        let pdata = test_image::pdata(&entries);
        let pdata_rva = unwind_rva + 0x1000;
        let image = test_image::build(
            true,
            &[
                (".text", 0x1000, CODE, code),
                (".xdata", unwind_rva, RDATA, unwind),
                (".pdata", pdata_rva, RDATA, pdata.clone()),
            ],
            &[(3, pdata_rva, pdata.len() as u32)],
            0,
        );
        (image, functions)
    }

    fn counting() -> (CancelProbe, Arc<AtomicUsize>) {
        let asked = Arc::new(AtomicUsize::new(0));
        let seen = asked.clone();
        let probe: CancelProbe = Arc::new(move || {
            seen.fetch_add(1, Ordering::Relaxed);
            false
        });
        (probe, asked)
    }

    type Outcome = (BTreeMap<u32, u32>, u64, u64, usize, usize, usize);

    fn outcome(targets: BTreeMap<u32, u32>, budget: &Budget, asked: &AtomicUsize) -> Outcome {
        (
            targets,
            budget.left,
            budget.decoded,
            budget.long_walks,
            budget.walks_not_made,
            asked.load(Ordering::Relaxed),
        )
    }

    /// The walks recorded ahead and replayed give the walk in order's
    /// targets, budget counts and asks — under a budget that pays for
    /// everything, one that runs out inside a walk, one that runs out
    /// between runs, and none — through both recorders: one after the
    /// other, and (under `parallel`) the one `call_targets` uses.
    #[test]
    fn the_walks_recorded_ahead_answer_as_the_walks_in_order() {
        let (image, functions) = image(3000, MAX_FUNCTION_DECODE_BYTES + 0x100);
        let total = {
            let mut budget = Budget::with_limits(u64::MAX, MAX_FUNCTION_CANDIDATES);
            call_targets_in_order(&image, &functions, &mut budget, &Checkpoint::never());
            assert_eq!(budget.long_walks, 1, "the long function's walk is cut");
            budget.decoded
        };
        assert!(total > 1 << 20, "the fixture decodes {total} bytes");
        for limit in [u64::MAX, total, total / 2, total / 3 + 7, 100_000, 77, 0] {
            let (probe, asked) = counting();
            let checkpoint = Checkpoint::new(Some(&probe));
            let mut budget = Budget::with_limits(limit, MAX_FUNCTION_CANDIDATES);
            let targets = call_targets_in_order(&image, &functions, &mut budget, &checkpoint);
            let in_order = outcome(targets, &budget, &asked);

            let serial = |run: Range<usize>, cap: u64| -> Vec<WalkTrace> {
                let mut scratch = WalkScratch::default();
                run.map(|i| trace_walk(&image, functions.get(i), cap, &mut scratch))
                    .collect()
            };
            let (probe, asked) = counting();
            let checkpoint = Checkpoint::new(Some(&probe));
            let mut budget = Budget::with_limits(limit, MAX_FUNCTION_CANDIDATES);
            let targets = call_targets_ahead(&functions, &mut budget, &checkpoint, &serial);
            assert_eq!(outcome(targets, &budget, &asked), in_order, "limit {limit}");

            let (probe, asked) = counting();
            let checkpoint = Checkpoint::new(Some(&probe));
            let mut budget = Budget::with_limits(limit, MAX_FUNCTION_CANDIDATES);
            let targets = call_targets(&image, &functions, &mut budget, &checkpoint);
            assert_eq!(outcome(targets, &budget, &asked), in_order, "limit {limit}");
        }
    }
}

// ===========================================================================
// x64: the delay-load stubs
// ===========================================================================

/// Every x64 delay-load stub in `image`'s executable sections: the
/// `__imp_load_<name>` thunk MSVC's linker emits per delay-loaded import,
/// `lea rax, [rip + slot]` (`48 8D 05 disp32`) then `jmp rel32` (`E9`) to
/// the library's `__tailMerge_<dll>`, where `slot` is one of the delay-load
/// IAT slots (`delay_slots`) and the jump lands in code. Stub → its slot.
///
/// The rule is the metadata's: the `lea` names a slot the delay-import
/// directory declares, so no other code matches. It is read from the code
/// rather than from the slot's value because the slot is rewritten when the
/// import is bound — a dump's slot names the other module, the file's names
/// the stub — and the code is the same in both.
///
/// Asks `checkpoint` once per section, once per [`STUB_SEARCH_CHUNK`] bytes
/// searched, and every [`cancel::PER_ITEM`] `lea` matches (task R8; the
/// per-chunk ask in K2 stage GREEN part 2).
pub(super) fn delay_load_stubs(
    image: &PeImage,
    delay_slots: &BTreeSet<u32>,
    checkpoint: &Checkpoint<'_>,
) -> BTreeMap<u32, u32> {
    let mut out = BTreeMap::new();
    if !image.is_64_bit() || delay_slots.is_empty() {
        return out;
    }
    let bytes = image.image();
    let mut stride = checkpoint.stride(cancel::PER_ITEM);
    for section in image.sections() {
        if checkpoint.poll() {
            break;
        }
        if !image.is_code_rva(section.rva) {
            continue;
        }
        let start = section.rva as usize;
        let end = (section.end_rva() as usize).min(bytes.len());
        if start >= end {
            continue;
        }
        // The section's present bytes (task FUZZ-F1): the pattern holds no
        // zero byte, so it lies inside one stretch or nowhere; a stub read
        // past a stretch reads the zero fill after it, as it did in the flat
        // image.
        //
        // Taken a chunk at a time, with an ask between chunks: joining a
        // whole section's present runs copies them (`stretches` owns what it
        // joins), and the search over the result is one stretch of work the
        // probe never saw — 213 ms on a large `.text` (task K2 stage GREEN
        // part 2, the cancel-latency round). The chunks overlap by the
        // pattern's length less one, so the hits are exactly the hits of one
        // pass over the whole section; a stub found twice inserts the same
        // pair twice, which is the same map.
        let mut chunk = start;
        'section: while chunk < end {
            if checkpoint.poll() {
                break 'section;
            }
            let stop = (chunk + STUB_SEARCH_CHUNK).min(end);
            let upto = (stop + 2).min(end);
            for (rva, code) in bytes.stretches(chunk..upto) {
                for hit in memchr::memmem::find_iter(&code, &[0x48, 0x8D, 0x05]) {
                    let at = rva + hit - start;
                    if stride.tick() {
                        break 'section;
                    }
                    let Some(stub) = (at + 12 <= end - start)
                        .then(|| bytes.read_array::<12>(start + at))
                        .flatten()
                    else {
                        continue;
                    };
                    if stub[7] != 0xE9 {
                        continue;
                    }
                    let Some(rva) = u32::try_from(start + at).ok() else {
                        continue;
                    };
                    let disp = i32::from_le_bytes([stub[3], stub[4], stub[5], stub[6]]);
                    let jump = i32::from_le_bytes([stub[8], stub[9], stub[10], stub[11]]);
                    let slot = i64::from(rva) + 7 + i64::from(disp);
                    let merge = i64::from(rva) + 12 + i64::from(jump);
                    let (Ok(slot), Ok(merge)) = (u32::try_from(slot), u32::try_from(merge)) else {
                        continue;
                    };
                    if delay_slots.contains(&slot) && image.is_code_rva(merge) {
                        out.insert(rva, slot);
                    }
                }
            }
            chunk = stop;
        }
    }
    out
}

/// How many bytes of a section [`delay_load_stubs`] joins and searches between
/// two asks of the cancel probe: 1 MiB. Joining and searching a 20 MiB `.text`
/// in one go is a stretch no ask interrupts, which is where the measured 165 ms
/// (then 213 ms, once the search alone was chunked and the join was not) gap
/// was.
const STUB_SEARCH_CHUNK: usize = 1 << 20;

// ===========================================================================
// x64: code pointers the base relocations name
// ===========================================================================

/// Why a relocated code pointer was not taken as a function start.
pub(super) const REJECT_PAST_VIRTUAL_SIZE: &str =
    "the target is at or past its section's VirtualSize (the page the loader rounds up to)";
pub(super) const REJECT_SECTION_BOUNDS: &str = "the target is the first byte of a section and the next relocated slot is that section's end: a [begin, end) pair naming the section, not a function";
pub(super) const REJECT_DATA: &str =
    "the target lies inside a data directory or a data symbol the image's metadata names";
pub(super) const REJECT_INSIDE_FUNCTION: &str =
    "the target lies strictly inside a range .pdata gives a function";
pub(super) const REJECT_LOADER_WRITTEN: &str = "the slot is one the loader rewrites (an IAT or delay-load IAT slot, a Load Config function-pointer slot): its value is the file's until the loader writes it";
pub(super) const REJECT_WRITABLE_SITE: &str = "the slot lies in a writable section: the process may rewrite it, so a dump's value is not the file's";

/// What [`relocated_code_pointers`] found.
pub(super) struct RelocatedPointers {
    /// Target → the lowest site naming it.
    pub found: BTreeMap<u32, u32>,
    /// Pointers into code rejected, by rule.
    pub rejected: BTreeMap<&'static str, usize>,
    /// `DIR64` sites outside every executable section whose target is code.
    pub into_code: usize,
    /// What the relocation walk left out (`Degraded` and worse; today its
    /// cut, `PE0134`): the map built from these pointers is missing the same
    /// (R26 fix round 1, M3).
    pub degraded: Vec<crate::diagnostics::Refusal>,
}

/// Disjoint, sorted intervals covering `ranges`.
pub(super) fn merged(ranges: Vec<(u32, u32)>) -> Vec<(u32, u32)> {
    merged_under(ranges, &Checkpoint::never())
}

/// [`merged`] asking `checkpoint`: the sort in runs and merges
/// ([`cancel::sort_by_key_under`] — by the whole pair, which orders the
/// pairs exactly as `sort_unstable` does, since equal pairs are
/// indistinguishable), and the sweep every [`cancel::PER_ITEM`] ranges.
/// Stopped, the answer is partial and the build that asked refuses its call
/// (fix round 2: the million-range sort of `msedge.dll`'s `.pdata` in one
/// piece was 31 ms between two asks, 107 ms on a loaded host).
pub(super) fn merged_under(
    mut ranges: Vec<(u32, u32)>,
    checkpoint: &Checkpoint<'_>,
) -> Vec<(u32, u32)> {
    ranges.retain(|(start, end)| start < end);
    if !cancel::sort_by_key_under(&mut ranges, |&range| range, checkpoint) {
        return Vec::new();
    }
    let mut out: Vec<(u32, u32)> = Vec::with_capacity(ranges.len());
    let mut stride = checkpoint.stride(cancel::PER_ITEM);
    for (start, end) in ranges {
        if stride.tick() {
            return out;
        }
        match out.last_mut() {
            Some(last) if start <= last.1 => last.1 = last.1.max(end),
            _ => out.push((start, end)),
        }
    }
    out
}

pub(super) fn in_merged(intervals: &[(u32, u32)], rva: u32) -> bool {
    let at = intervals.partition_point(|&(start, _)| start <= rva);
    at.checked_sub(1).is_some_and(|i| rva < intervals[i].1)
}

/// Every `IMAGE_REL_BASED_DIR64` relocation whose site lies in a
/// **non-executable, non-writable** section, outside the slots the loader
/// rewrites (`loader_written`, merged: the IAT, every delay-load IAT slot,
/// every Load Config function-pointer slot), and
/// whose stored pointer names code, held to the structural rules of the
/// parent module's doc: the target inside its
/// section's `VirtualSize`; not the first half of a `[section start, section
/// end)` pair; not inside a data directory or data symbol (`data`, merged);
/// not strictly inside a `.pdata` range (`function_ranges`: every primary
/// extent and fragment, [`merged`] — the caller has merged them already
/// for its own rule, task R8; `range_starts`: the **primaries'** first
/// bytes — a fragment's first byte is inside its function, review M3). An
/// error when the relocation directory is refused.
pub(super) fn relocated_code_pointers(
    image: &PeImage,
    loader_written: &[(u32, u32)],
    data: &[(u32, u32)],
    function_ranges: &[(u32, u32)],
    range_starts: &BTreeSet<u32>,
    checkpoint: &Checkpoint<'_>,
) -> anyhow::Result<RelocatedPointers> {
    let mut out = RelocatedPointers {
        found: BTreeMap::new(),
        rejected: BTreeMap::new(),
        into_code: 0,
        degraded: Vec::new(),
    };
    if !image.is_64_bit() {
        return Ok(out);
    }
    let (blocks, notes) = relocation_blocks(image)?;
    out.degraded = notes
        .into_iter()
        .map(crate::diagnostics::Refusal::from)
        .filter(|entry| entry.severity >= crate::diagnostics::Severity::Degraded)
        .collect();
    let bytes = image.image();
    let base = image.base();
    // Every DIR64 site's pointer, as an RVA of this image when it is one.
    // Sized for every entry up front, so the map never grows inside the
    // loop below: a growth re-hashes every entry held so far in one piece,
    // and at a million entries that was 19 ms between two asks on Chromium
    // x64 (fix round 2, measured). The count is an upper bound (it takes
    // every kind of entry); the memory is what the map reached anyway.
    let entries: usize = blocks.iter().map(|block| block.entries.len()).sum();
    let mut pointers: HashMap<u32, Option<u32>> = HashMap::with_capacity(entries);
    let mut sites: Vec<u32> = Vec::with_capacity(entries);
    // Every relocation entry and every site (task R8): stopped early, the
    // answer is partial and the build that asked refuses its call.
    // Asked per entry, not per block: a block holds up to 2,048 entries and
    // each costs a hash insert (task R8: 31 ms between two asks on Chromium
    // x64 when the stride counted blocks).
    let mut stride = checkpoint.stride(cancel::PER_ITEM);
    if checkpoint.poll() {
        return Ok(out);
    }
    for block in &blocks {
        for &(kind, offset) in &block.entries {
            if stride.tick() {
                return Ok(out);
            }
            if kind != IMAGE_REL_BASED_DIR64 {
                continue;
            }
            let Some(site) = block.page_rva.checked_add(u32::from(offset)) else {
                continue;
            };
            let start = site as usize;
            let Some(raw) = bytes.read_array::<8>(start) else {
                continue;
            };
            let target = u64::from_le_bytes(raw)
                .checked_sub(base)
                .filter(|rva| *rva < image.size_of_image())
                .and_then(|rva| u32::try_from(rva).ok());
            if pointers.insert(site, target).is_none() {
                sites.push(site);
            }
        }
    }
    sites.sort_unstable();
    if checkpoint.poll() {
        return Ok(out);
    }
    let sections = image.sections();
    let section_of = |rva: u32| sections.iter().find(|s| s.rva <= rva && rva < s.end_rva());
    let effective_size = |s: &crate::pe_image::MappedSection| {
        if s.virtual_size == 0 {
            s.raw_size
        } else {
            s.virtual_size
        }
    };
    let range_intervals = function_ranges;
    for &site in &sites {
        if stride.tick() {
            return Ok(out);
        }
        // The site: inside a section, and not an executable one.
        if section_of(site).is_none() || image.is_code_rva(site) {
            continue;
        }
        let site_rule = if in_merged(loader_written, site) {
            Some(REJECT_LOADER_WRITTEN)
        } else if section_of(site).is_some_and(|s| s.characteristics & 0x8000_0000 != 0) {
            Some(REJECT_WRITABLE_SITE)
        } else {
            None
        };
        if let Some(rule) = site_rule {
            if pointers
                .get(&site)
                .copied()
                .flatten()
                .is_some_and(|t| image.is_code_rva(t))
            {
                out.into_code += 1;
                *out.rejected.entry(rule).or_default() += 1;
            }
            continue;
        }
        let Some(Some(target)) = pointers.get(&site).copied() else {
            continue;
        };
        if !image.is_code_rva(target) {
            continue;
        }
        out.into_code += 1;
        let Some(section) = section_of(target) else {
            continue;
        };
        let size = effective_size(section);
        let reject = if u64::from(target) >= u64::from(section.rva) + u64::from(size) {
            Some(REJECT_PAST_VIRTUAL_SIZE)
        } else if target == section.rva
            && site
                .checked_add(8)
                .and_then(|next| pointers.get(&next).copied().flatten())
                .is_some_and(|end| u64::from(end) == u64::from(section.rva) + u64::from(size))
        {
            Some(REJECT_SECTION_BOUNDS)
        } else if in_merged(data, target) {
            Some(REJECT_DATA)
        } else if in_merged(range_intervals, target) && !range_starts.contains(&target) {
            Some(REJECT_INSIDE_FUNCTION)
        } else {
            None
        };
        match reject {
            Some(rule) => *out.rejected.entry(rule).or_default() += 1,
            None => {
                let first = out.found.entry(target).or_insert(site);
                *first = (*first).min(site);
            }
        }
    }
    Ok(out)
}

// ===========================================================================
// x86: the straight-line descent, candidates only
// ===========================================================================

/// Which bytes the x86 walks have decoded (task FUZZ-F1 round 1): a bit
/// per byte of every stretch of executable-section bytes the image holds,
/// and, for a walk that runs on into zero fill, the ranges it decoded there.
/// Until round 1 this was a bit per byte of `SizeOfImage` — 128 MiB for a
/// PE32 of a few KB declaring 1 GiB; now it is an eighth of the code the
/// image holds, plus one range per stretch a walk decoded in zero fill (a
/// walk is budgeted, so there are at most as many as walks).
struct Coverage {
    /// `(start, end, bits)` per present stretch of executable bytes,
    /// ascending and disjoint.
    runs: Vec<(u32, u32, Vec<u64>)>,
    /// Decoded ranges outside every run, `start → end`, disjoint and
    /// merged where they touch.
    fill: BTreeMap<u32, u32>,
}

impl Coverage {
    fn of(image: &PeImage) -> Self {
        let mut runs: Vec<(u32, u32, Vec<u64>)> = Vec::new();
        for section in image.sections() {
            if !image.is_code_rva(section.rva) {
                continue;
            }
            let (start, end) = (section.rva as usize, section.end_rva() as usize);
            for (rva, bytes) in image.image().stretches(start..end) {
                let (from, to) = (rva as u32, (rva + bytes.len()) as u32);
                // The bits of the bytes present, one per byte.
                let len = (to - from) as usize;
                runs.push((from, to, vec![0u64; len.div_ceil(64)]));
            }
        }
        runs.sort_by_key(|run| run.0);
        Coverage {
            runs,
            fill: BTreeMap::new(),
        }
    }

    /// The run holding `rva`, by index.
    fn run_of(&self, rva: u32) -> Option<usize> {
        let index = self.runs.partition_point(|run| run.1 <= rva);
        (self.runs.get(index)?.0 <= rva).then_some(index)
    }

    fn get(&self, rva: u32) -> bool {
        if let Some(index) = self.run_of(rva) {
            let (start, _, bits) = &self.runs[index];
            let at = (rva - start) as usize;
            return bits[at / 64] & (1 << (at % 64)) != 0;
        }
        self.fill
            .range(..=rva)
            .next_back()
            .is_some_and(|(_, &end)| rva < end)
    }

    /// Mark `from..to` decoded.
    fn set(&mut self, from: u32, to: u32) {
        let mut at = from;
        while at < to {
            if let Some(index) = self.run_of(at) {
                let (start, end, bits) = &mut self.runs[index];
                let stop = to.min(*end);
                for byte in at..stop {
                    let i = (byte - *start) as usize;
                    bits[i / 64] |= 1 << (i % 64);
                }
                at = stop;
            } else {
                // Zero fill (or no section) up to the next run.
                let next = self.runs.partition_point(|run| run.0 <= at);
                let stop = self.runs.get(next).map_or(to, |run| to.min(run.0));
                self.fill_range(at, stop);
                at = stop;
            }
        }
    }

    /// Add `from..to` to the zero-fill ranges, merged with its neighbours.
    fn fill_range(&mut self, mut from: u32, mut to: u32) {
        if let Some((&start, &end)) = self.fill.range(..=from).next_back()
            && end >= from
        {
            from = start;
            to = to.max(end);
            self.fill.remove(&start);
        }
        while let Some((&start, &end)) = self.fill.range(from..=to).next() {
            to = to.max(end);
            self.fill.remove(&start);
        }
        self.fill.insert(from, to);
    }
}

/// What a walk is: a known start, a candidate (a call target), or a tail
/// (a `jmp rel32` target — walked so its bytes are owned, never offered).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Walker {
    Candidate,
    Tail,
}

/// The x86 call-target candidates: a straight-line walk from every known
/// start (in address order), then from every call or tail target the walks
/// find (lowest first). A walk follows the fall-through and a two-byte `jmp
/// rel8`; it ends at `ret`, an interrupt, an indirect jump, a `jmp rel32`
/// (its target is queued as a **tail**: walked so its bytes are owned, never
/// offered as a candidate), an invalid instruction, or a byte an earlier
/// walk already decoded. A conditional branch is not followed. A `call
/// rel32` target in code that is not a known start is a candidate — unless,
/// when its turn comes, an earlier walk has already decoded that byte (it
/// lies inside, or is fallen through by, a body already walked): then it is
/// dropped. Target → the lowest call site.
pub(super) fn x86_candidates(
    image: &PeImage,
    known: &BTreeSet<u32>,
    budget: &mut Budget,
    checkpoint: &Checkpoint<'_>,
) -> BTreeMap<u32, u32> {
    let end = u32::try_from(image.size_of_image()).unwrap_or(u32::MAX);
    let mut covered = Coverage::of(image);
    let is_covered = |covered: &Coverage, rva: u32| covered.get(rva);
    // One straight-line walk; pushes `(target, site, walker)` for every call
    // and `jmp rel32` it meets.
    let walk = |start: u32,
                covered: &mut Coverage,
                budget: &mut Budget,
                found: &mut Vec<(u32, u32, Walker)>| {
        let mut at = start;
        let mut decoded_here: u64 = 0;
        loop {
            if is_covered(covered, at) || !image.is_code_rva(at) {
                return;
            }
            let Some(instruction) = decode_at(image, 32, at, end) else {
                return;
            };
            let len = instruction.len() as u32;
            if decoded_here + u64::from(len) > u64::from(MAX_FUNCTION_DECODE_BYTES) {
                budget.long_walks += 1;
                return;
            }
            if !budget.charge(u64::from(len)) {
                budget.walks_not_made += 1;
                return;
            }
            decoded_here += u64::from(len);
            covered.set(at, at.saturating_add(len).min(end));
            let Some(next) = at.checked_add(len) else {
                return;
            };
            match instruction.flow_control() {
                FlowControl::Call => {
                    if let Some(target) = near_target(image, &instruction)
                        && target != next
                        && image.is_code_rva(target)
                    {
                        found.push((target, at, Walker::Candidate));
                    }
                    at = next;
                }
                FlowControl::UnconditionalBranch => {
                    let target = near_target(image, &instruction);
                    match target {
                        Some(target) if len == 2 => at = target,
                        Some(target) if image.is_code_rva(target) => {
                            found.push((target, at, Walker::Tail));
                            return;
                        }
                        _ => return,
                    }
                }
                FlowControl::Next
                | FlowControl::ConditionalBranch
                | FlowControl::IndirectCall
                | FlowControl::XbeginXabortXend => at = next,
                FlowControl::Return
                | FlowControl::IndirectBranch
                | FlowControl::Interrupt
                | FlowControl::Exception => return,
            }
        }
    };
    let mut candidates: BTreeMap<u32, u32> = BTreeMap::new();
    let mut pending: BTreeMap<u32, Walker> = BTreeMap::new();
    let mut settled: HashSet<u32> = HashSet::new();
    let mut found: Vec<(u32, u32, Walker)> = Vec::new();
    let offer = |found: &mut Vec<(u32, u32, Walker)>,
                 candidates: &mut BTreeMap<u32, u32>,
                 pending: &mut BTreeMap<u32, Walker>,
                 settled: &HashSet<u32>,
                 budget: &mut Budget| {
        for (target, site, walker) in found.drain(..) {
            if known.contains(&target) {
                continue;
            }
            if walker == Walker::Candidate {
                if let Some(first) = candidates.get_mut(&target) {
                    *first = (*first).min(site);
                    continue;
                }
                if settled.contains(&target) {
                    // Walked as a tail already, or dropped: a call to it now
                    // makes it no more a start than it was.
                    continue;
                }
                if candidates.len() >= budget.candidate_limit {
                    budget.candidates_capped = true;
                    continue;
                }
                candidates.insert(target, site);
                pending.insert(target, Walker::Candidate);
            } else if !settled.contains(&target) && !pending.contains_key(&target) {
                pending.insert(target, Walker::Tail);
            }
        }
    };
    // One walk per known start and per target (task R8): asked every
    // `PER_WALK` walks; stopped early, the build refuses its call.
    let mut stride = checkpoint.stride(cancel::PER_WALK);
    for &start in known {
        if stride.tick() {
            return candidates;
        }
        if budget.spent() {
            budget.walks_not_made += 1;
            continue;
        }
        walk(start, &mut covered, budget, &mut found);
        offer(&mut found, &mut candidates, &mut pending, &settled, budget);
    }
    while let Some((start, walker)) = pending.pop_first() {
        if stride.tick() {
            return candidates;
        }
        settled.insert(start);
        if is_covered(&covered, start) {
            if walker == Walker::Candidate {
                candidates.remove(&start);
            }
            continue;
        }
        if budget.spent() {
            budget.walks_not_made += 1;
            continue;
        }
        walk(start, &mut covered, budget, &mut found);
        offer(&mut found, &mut candidates, &mut pending, &settled, budget);
    }
    candidates
}
