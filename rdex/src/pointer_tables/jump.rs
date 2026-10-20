//! The jump-table decoder: a function's code, read with iced, back from each
//! indirect jump to the table it reads (critique items 34–39, the
//! controller's ruling 2).
//!
//! # What is read at a dispatch site
//!
//! Each range of a function is decoded **once** into a [`Code`], with an
//! index: per general-purpose register the instructions that write it, per
//! instruction the last call at or before it, and the conditional branches
//! by target. Every dataflow question a dispatch site asks is answered from
//! that index — a binary search, or a walk of at most [`SLICE_WINDOW`]
//! instructions — so the work per site does not grow with the function
//! (review I-1 measured 8× the sites costing 71× the time before the index;
//! `tests/pointer_tables_test.rs` holds the curve to linear).
//!
//! At every indirect jump the decoder follows **register dataflow** back
//! through the straight-line code before it (to the previous unconditional
//! transfer or call):
//!
//! | the jump | the value it jumps to | kind |
//! |---|---|---|
//! | `jmp r` | `r = e + b`, `b` the image base (`lea b, [rip+__ImageBase]`), `e` from `mov e32, [b+i*4+disp]` | `RvaFromImageBase`, table at `base + disp` |
//! | `jmp r` | `r = e + t`, `t` from `lea t, [rip+T]`, `e` from `movsxd e, [t+i*4]` | `RelativeToTable`, table at `T` |
//! | `jmp r` | `r` from `mov r, [t+i*8+disp]`, `t` a known address | `Absolute64` |
//! | `jmp r` | `r` from `mov r32, [i*4+disp]` (x86) | `Absolute32` |
//! | `jmp [t+i*8+disp]` / `jmp [i*4+disp]` | — | `Absolute64` / `Absolute32` |
//! | `jmp stub`, where `stub`'s one instruction is `jmp r` | as `jmp r` at the site | the same, `through_stub` set |
//!
//! An address register may be set before the straight-line run. A
//! **volatile** register is taken from the nearest write before the run
//! with no call between (a call clobbers it: Win64 `rax`, `rcx`, `rdx`,
//! `r8`–`r11`); a **callee-saved** one only when every write to it in the
//! whole function (an epilogue's `pop` aside) sets the same address —
//! answered once per register per function. When neither settles it and
//! the load is MSVC's `mov e32, [b+i*4+table_rva]; add r, b` — one register
//! `b` in both places — the table is read on the hypothesis that `b` is the
//! image base and the site is marked `base_inferred`.
//!
//! Then the index: when it was loaded by `movzx i, byte [b+j+disp2]` (x64)
//! or `movzx i, byte [j+disp2]` (x86) the table is two-level
//! (`ByteIndexed`). The index is followed back through copies,
//! zero-extensions and sign-extensions to its bound — a
//! [`BoundSource`](super::BoundSource) records which shape gave it: `cmp`
//! then `ja`/`jae`; `cmp` then `jbe`/`jb` to the table's block; `/Od`'s
//! `cmp [slot], imm` before the reload from that slot; rustc's debug `sub
//! eax, N; ja` on the register the index was spilled from; or an `and`
//! mask, which bounds the **value** and not the table. Past the bound,
//! `sub`/`add`/`lea`/`dec`/`inc` give the bias. A shape that does not
//! complete is named (`PE0061`), never guessed.
//!
//! # What makes it a jump table
//!
//! The sites of one function are resolved first, then each table is read:
//! an **exact** bound that runs into the next table another site of the same
//! function reads is a contradiction and the site is refused; a mask-bounded
//! table stops at the next table and at its first entry that is not a
//! target. Every non-null target must be an **instruction boundary of the
//! function's own decoded code** inside the site's
//! [`FunctionExtent`](super::FunctionExtent) — review I-2 measured GCC's
//! 9-entry tables read as 16 under a mask, seven targets landing
//! mid-instruction, all inside the function. Tables are registered by
//! `(address, kind)`: sites reading one table share it, and every slot is
//! charged against [`MAX_POINTER_TABLE_SLOTS_PER_IMAGE`] before it is read.
//! What a table was checked against is kept per `(address, kind, extent)`
//! and extended, never redone: a later site of the same function reads
//! only the entries past the furthest one checked.

use std::cell::OnceCell;
use std::collections::HashMap;
use std::sync::Arc;

use iced_x86::{
    ConditionCode, Decoder, DecoderOptions, FlowControl, Instruction, InstructionInfoFactory,
    Mnemonic, OpAccess, OpKind, Register,
};

use super::{
    BoundSource, ExtentEvidence, FunctionExtent, IndexRule, JumpEntryKind, JumpSite, JumpTableKind,
    PointerTablesError, PtrTable, TableEnd, TableShape,
};
use crate::cancel::{Checkpoint, Stride};
use crate::diagnostics;
use crate::limits::{
    MAX_DECODE_BYTES_PER_IMAGE, MAX_DECODE_BYTES_PER_IMAGE_BYTE, MAX_FUNCTION_DECODE_BYTES,
    MAX_JUMP_TABLE_ENTRIES, MAX_JUMP_TABLE_ENTRIES_READ_PER_IMAGE,
    MAX_POINTER_TABLE_SLOTS_PER_IMAGE, MAX_POINTER_TABLES,
};
use crate::rtti::scan::{Module, Sink};

/// How many instructions back from a dispatch the dataflow walk reads in
/// one straight-line run: the longest MSVC, clang and GCC dispatch
/// sequences measured are eight instructions from the bound check to the
/// jump. A rule constant, not an allocation cap.
pub(crate) const SLICE_WINDOW: usize = 32;

/// No instruction (an index into a [`Code`]).
const NONE: u32 = u32::MAX;

// ===========================================================================
// Budgets
// ===========================================================================

/// The image's decode budget: [`MAX_DECODE_BYTES_PER_IMAGE`], or
/// [`MAX_DECODE_BYTES_PER_IMAGE_BYTE`] × `SizeOfImage` when that is smaller
/// ([`fitted_to`](Self::fitted_to), task R13).
pub(crate) struct DecodeBudget {
    left: std::cell::Cell<u64>,
    /// What it started at, for the message that says it was spent.
    pub limit: u64,
    /// `Some(SizeOfImage)` when [`limit`](Self::limit) is the image's
    /// proportional budget rather than the absolute one — for the message.
    proportional_to: Option<u64>,
    /// Function ranges not decoded because the budget was gone.
    pub skipped: std::cell::Cell<usize>,
    /// The bytes charged so far — every byte handed to the decoder — for
    /// the summary (`PE0064`), which is how a test sees the work (task R13).
    decoded: std::cell::Cell<u64>,
}

impl DecodeBudget {
    pub fn new() -> Self {
        Self::with_limit(MAX_DECODE_BYTES_PER_IMAGE)
    }

    /// A budget of `limit` bytes — the tests' door to `PE0063`.
    pub fn with_limit(limit: u64) -> Self {
        DecodeBudget {
            left: std::cell::Cell::new(limit),
            limit,
            proportional_to: None,
            skipped: std::cell::Cell::new(0),
            decoded: std::cell::Cell::new(0),
        }
    }

    /// A fresh budget for an image of `size_of_image` bytes: this one's
    /// limit, or [`MAX_DECODE_BYTES_PER_IMAGE_BYTE`] × `size_of_image` when
    /// that is smaller (task R13). Every door fits its budget to the image
    /// before the first decode, so none decodes past the multiple.
    pub fn fitted_to(&self, size_of_image: u64) -> DecodeBudget {
        let proportional = size_of_image.saturating_mul(MAX_DECODE_BYTES_PER_IMAGE_BYTE);
        let mut fitted = Self::with_limit(self.limit.min(proportional));
        if proportional < self.limit {
            fitted.proportional_to = Some(size_of_image);
        }
        fitted
    }

    /// Which ceiling [`limit`](Self::limit) is, in the words the diagnostics
    /// use.
    pub fn named(&self) -> String {
        match self.proportional_to {
            Some(size) => format!(
                "MAX_DECODE_BYTES_PER_IMAGE_BYTE ({MAX_DECODE_BYTES_PER_IMAGE_BYTE}) × SizeOfImage ({size})"
            ),
            None => "MAX_DECODE_BYTES_PER_IMAGE".to_string(),
        }
    }

    /// The bytes charged so far.
    pub fn decoded(&self) -> u64 {
        self.decoded.get()
    }

    fn spend(&self, bytes: u64) -> bool {
        let left = self.left.get();
        if left < bytes {
            self.left.set(0);
            return false;
        }
        self.left.set(left - bytes);
        self.decoded.set(self.decoded.get() + bytes);
        true
    }

    /// The bytes left: where [`Unit::plan`] starts its account of what the
    /// decodes it plans will be charged.
    #[cfg_attr(
        all(not(feature = "parallel"), not(test)),
        expect(dead_code, reason = "units are decoded ahead under `parallel` only")
    )]
    pub fn left(&self) -> u64 {
        self.left.get()
    }
}

/// [`DecodeBudget::spend`] on a plain count of bytes left: the same answer,
/// the same count after it.
#[cfg_attr(
    all(not(feature = "parallel"), not(test)),
    expect(dead_code, reason = "units are decoded ahead under `parallel` only")
)]
fn spend_from(left: &mut u64, bytes: u64) -> bool {
    if *left < bytes {
        *left = 0;
        return false;
    }
    *left -= bytes;
    true
}

/// The image's table and slot budget: every table and every slot is
/// charged **before** it is held ([`MAX_POINTER_TABLES`],
/// [`MAX_POINTER_TABLE_SLOTS_PER_IMAGE`]). Atomic because the data scan's
/// sections run under `parallel`.
pub(crate) struct TableBudget {
    tables: std::sync::atomic::AtomicUsize,
    slots: std::sync::atomic::AtomicUsize,
    slot_cap: usize,
}

impl TableBudget {
    pub fn new() -> Self {
        Self::with_slot_cap(MAX_POINTER_TABLE_SLOTS_PER_IMAGE)
    }

    /// A budget of `slot_cap` slots — the tests' door to `TooManySlots`.
    pub fn with_slot_cap(slot_cap: usize) -> Self {
        TableBudget {
            tables: std::sync::atomic::AtomicUsize::new(0),
            slots: std::sync::atomic::AtomicUsize::new(0),
            slot_cap,
        }
    }

    /// One more table, or the refusal naming the cap.
    pub fn table(&self) -> Result<(), PointerTablesError> {
        let count = self
            .tables
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            + 1;
        if count > MAX_POINTER_TABLES {
            return Err(PointerTablesError::TooManyTables {
                count,
                cap: MAX_POINTER_TABLES,
            });
        }
        Ok(())
    }

    /// `n` more slots, or the refusal naming the cap.
    pub fn slots(&self, n: usize) -> Result<(), PointerTablesError> {
        let count = self
            .slots
            .fetch_add(n, std::sync::atomic::Ordering::Relaxed)
            .saturating_add(n);
        if count > self.slot_cap {
            return Err(PointerTablesError::TooManySlots {
                count,
                cap: self.slot_cap,
            });
        }
        Ok(())
    }

    /// Return `n` slots charged for a run that turned out not to be a table
    /// (a lone pointer, or a decoded table the invariant refused), released
    /// at once.
    pub fn refund(&self, n: usize) {
        self.slots
            .fetch_sub(n, std::sync::atomic::Ordering::Relaxed);
    }

    /// Return one table charged for a table the invariant refused.
    pub fn refund_table(&self) {
        self.tables
            .fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
    }

    pub fn spent(&self) -> (usize, usize) {
        (
            self.tables.load(std::sync::atomic::Ordering::Relaxed),
            self.slots.load(std::sync::atomic::Ordering::Relaxed),
        )
    }
}

// ===========================================================================
// Decoded code, indexed once
// ===========================================================================

/// One decoded range and its index.
pub(crate) struct Code {
    pub insns: Vec<Instruction>,
    /// The index the dispatch analysis reads, built on first use
    /// ([`Code::index`]).
    index: OnceCell<CodeIndex>,
    /// Targets of direct `call`s — function starts the code states.
    pub calls: Vec<u64>,
    is_64: bool,
}

/// What the dispatch analysis looks up in a [`Code`]'s instructions.
struct CodeIndex {
    /// Per instruction: the full general-purpose registers it writes, a bit
    /// per register.
    writes: Vec<u16>,
    /// Per register (by `number()`): the indices of the instructions that
    /// write it, ascending.
    writers: [Vec<u32>; 16],
    /// Per instruction: the index of the last call at or before it, or
    /// [`NONE`].
    last_call: Vec<u32>,
    /// Conditional branches by target VA.
    branches_to: HashMap<u64, Vec<u32>>,
}

impl CodeIndex {
    /// The index of `insns`, in their order.
    fn of(insns: &[Instruction]) -> CodeIndex {
        let mut info = InstructionInfoFactory::new();
        let mut index = CodeIndex {
            writes: Vec::with_capacity(insns.len()),
            writers: Default::default(),
            last_call: Vec::with_capacity(insns.len()),
            branches_to: HashMap::new(),
        };
        let mut last_call = NONE;
        for (at, instruction) in insns.iter().enumerate() {
            let at = at as u32;
            let mask = info
                .info(instruction)
                .used_registers()
                .iter()
                .filter(|used| {
                    matches!(
                        used.access(),
                        OpAccess::Write
                            | OpAccess::CondWrite
                            | OpAccess::ReadWrite
                            | OpAccess::ReadCondWrite
                    )
                })
                .fold(0u16, |mask, used| mask | gpr_bit(used.register()));
            for bit in 0..16 {
                if mask & (1 << bit) != 0 {
                    index.writers[bit].push(at);
                }
            }
            if instruction.is_jcc_short_or_near() {
                index
                    .branches_to
                    .entry(instruction.near_branch_target())
                    .or_default()
                    .push(at);
            }
            if matches!(
                instruction.flow_control(),
                FlowControl::Call | FlowControl::IndirectCall
            ) {
                last_call = at;
            }
            index.last_call.push(last_call);
            index.writes.push(mask);
        }
        index
    }
}

/// The bit for a general-purpose register's full form, or 0.
fn gpr_bit(register: Register) -> u16 {
    let full = register.full_register();
    if full.is_gpr64() || full.is_gpr32() {
        1 << (full.number() % 16)
    } else {
        0
    }
}

fn is_near_branch(instruction: &Instruction) -> bool {
    matches!(
        instruction.op0_kind(),
        OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64
    )
}

impl Code {
    /// `bytes` decoded with instruction info, `stride` ticked by every
    /// instruction's length: once it says the call is cancelled the decode
    /// stops where it is, and the caller — which sees its checkpoint's
    /// sticky flag — refuses. A range is up to `MAX_FUNCTION_DECODE_BYTES`
    /// (a megabyte, 25 ms of decode), which a stride counted per function
    /// left in one piece between two asks (fix round 2).
    ///
    /// Only the instructions and the direct calls are taken here. The
    /// register and branch index ([`CodeIndex`]) is built from the stored
    /// instructions the first time the dispatch analysis asks for it (task
    /// R39): most functions have no dispatch, and the instruction info the
    /// index needs was half the scan's decode on `mshtml.dll`. Built later
    /// from the same instructions in the same order, it is the same index.
    pub fn decode(bytes: &[u8], va: u64, is_64: bool, stride: &mut Stride<'_, '_>) -> Code {
        let mut decoder =
            Decoder::with_ip(if is_64 { 64 } else { 32 }, bytes, va, DecoderOptions::NONE);
        let mut code = Code {
            // About four bytes an instruction on x64 and x86 alike: sized so
            // that a range's vector grows at most once or twice (task R39:
            // the growth of a 40-byte-per-entry vector was a tenth of the
            // decode).
            insns: Vec::with_capacity(bytes.len() / 4 + 1),
            index: OnceCell::new(),
            calls: Vec::new(),
            is_64,
        };
        while decoder.can_decode() {
            let instruction = decoder.decode();
            if stride.tick_by(u32::from(instruction.len() as u8)) {
                break;
            }
            if matches!(
                instruction.flow_control(),
                FlowControl::Call | FlowControl::IndirectCall
            ) && is_near_branch(&instruction)
            {
                code.calls.push(instruction.near_branch_target());
            }
            code.insns.push(instruction);
        }
        code
    }

    /// The register and branch index of [`insns`](Self::insns), built on
    /// first use.
    fn index(&self) -> &CodeIndex {
        self.index.get_or_init(|| CodeIndex::of(&self.insns))
    }

    /// A range decoded ahead ([`Unit::decode_replayed`]), with `stride`
    /// ticked by every instruction's length as [`decode`](Self::decode)
    /// ticks it: where the stride says the call is cancelled, the code is
    /// cut there, as the decode stops there.
    fn replayed(mut self, stride: &mut Stride<'_, '_>) -> Code {
        let stop = self
            .insns
            .iter()
            .position(|instruction| stride.tick_by(u32::from(instruction.len() as u8)));
        if let Some(stop) = stop {
            self.insns.truncate(stop);
            self.calls = self
                .insns
                .iter()
                .filter(|instruction| {
                    matches!(
                        instruction.flow_control(),
                        FlowControl::Call | FlowControl::IndirectCall
                    ) && is_near_branch(instruction)
                })
                .map(Instruction::near_branch_target)
                .collect();
        }
        self
    }

    fn writes(&self, index: usize, register: Register) -> bool {
        let bit = gpr_bit(register);
        bit != 0 && self.index().writes[index] & bit != 0
    }

    /// The first instruction of the straight-line run ending before `at`.
    fn block_start(&self, at: usize) -> usize {
        let mut start = at;
        while start > 0 && at - start < SLICE_WINDOW {
            if ends_a_run(&self.insns[start - 1]) {
                break;
            }
            start -= 1;
        }
        start
    }

    /// The last write to `register` in `start..before` — a binary search.
    fn last_write(&self, register: Register, start: usize, before: usize) -> Option<usize> {
        let bit = gpr_bit(register);
        if bit == 0 {
            return None;
        }
        let list = &self.index().writers[bit.trailing_zeros() as usize];
        let at = list.partition_point(|&i| (i as usize) < before);
        let index = *list.get(at.checked_sub(1)?)? as usize;
        (index >= start).then_some(index)
    }

    /// Whether `va` is the first byte of an instruction of this range.
    pub fn is_boundary(&self, va: u64) -> bool {
        self.insns.binary_search_by_key(&va, |i| i.ip()).is_ok()
    }

    /// Whether `va` lies in this range's decoded bytes.
    fn holds(&self, va: u64) -> bool {
        match (self.insns.first(), self.insns.last()) {
            (Some(first), Some(last)) => va >= first.ip() && va < last.next_ip(),
            _ => false,
        }
    }

    /// The indirect jumps (and direct jumps to a retpoline stub) of this
    /// range — the dispatch candidates.
    fn has_dispatch(&self) -> bool {
        self.insns.iter().any(|i| {
            i.flow_control() == FlowControl::IndirectBranch
                || (i.flow_control() == FlowControl::UnconditionalBranch && is_near_branch(i))
        })
    }
}

/// An instruction after which the straight-line code before a dispatch is
/// not known to flow: an unconditional transfer, a return, a call (it
/// clobbers the volatile registers), a trap, an undecodable byte.
fn ends_a_run(instruction: &Instruction) -> bool {
    matches!(
        instruction.flow_control(),
        FlowControl::UnconditionalBranch
            | FlowControl::IndirectBranch
            | FlowControl::Return
            | FlowControl::Call
            | FlowControl::IndirectCall
            | FlowControl::Interrupt
            | FlowControl::Exception
    ) || instruction.is_invalid()
}

/// The ranges of one function, decoded once, with the answer to "does every
/// write to this callee-saved register set the same address" cached per
/// register.
pub(crate) struct Unit {
    pub codes: Vec<Code>,
    agree: [OnceCell<Option<u64>>; 16],
}

impl Unit {
    /// Decode `ranges` (RVAs), each clamped to its code section and to
    /// [`MAX_FUNCTION_DECODE_BYTES`], charging `budget`.
    pub fn decode(
        module: &Module<'_>,
        ranges: &[(u32, u32)],
        budget: &DecodeBudget,
        sink: &mut Sink,
    ) -> Unit {
        let never = Checkpoint::never();
        Self::decode_under(module, ranges, budget, sink, &mut never.stride(1))
    }

    /// [`decode`](Self::decode) with `stride` ticked by every decoded
    /// instruction's length ([`Code::decode`]); a unit whose decode was
    /// stopped is partial, and its caller refuses the call.
    pub fn decode_under(
        module: &Module<'_>,
        ranges: &[(u32, u32)],
        budget: &DecodeBudget,
        sink: &mut Sink,
        stride: &mut Stride<'_, '_>,
    ) -> Unit {
        let mut codes = Vec::new();
        for &(begin, end) in ranges {
            let Some(section) = module.section_of_rva(begin) else {
                continue;
            };
            if !section.is_code {
                continue;
            }
            let mut len = end.saturating_sub(begin).min(section.end_rva() - begin);
            if len > MAX_FUNCTION_DECODE_BYTES {
                sink.degraded(
                    diagnostics::POINTER_TABLE_CEILING,
                    "function decode cap",
                    format!("function at RVA {begin:#x}"),
                    format!(
                        "the range RVA {begin:#x}..{end:#x} is {} bytes; MAX_FUNCTION_DECODE_BYTES ({MAX_FUNCTION_DECODE_BYTES}) of it were decoded for jump tables",
                        end.saturating_sub(begin)
                    ),
                );
                len = MAX_FUNCTION_DECODE_BYTES;
            }
            if !budget.spend(u64::from(len)) {
                budget.skipped.set(budget.skipped.get() + 1);
                continue;
            }
            let Some(va) = module.base.checked_add(u64::from(begin)) else {
                continue;
            };
            let Some(bytes) = module.bytes_at(va, len as usize) else {
                continue;
            };
            codes.push(Code::decode(&bytes, va, module.is_64, stride));
        }
        Unit {
            codes,
            agree: Default::default(),
        }
    }

    /// What [`decode_under`](Self::decode_under) will decode of `ranges`,
    /// decided without decoding and without charging anything (task R39,
    /// under `parallel`): per range, the address and length it will hand
    /// to the decoder, or `None` where it skips the range. `left` is the
    /// budget's account, charged here as `decode_under` will charge the
    /// budget, so a run of plans made in the order of the decodes says what
    /// each decode will be paid for.
    #[cfg_attr(
        all(not(feature = "parallel"), not(test)),
        expect(dead_code, reason = "units are decoded ahead under `parallel` only")
    )]
    pub fn plan(
        module: &Module<'_>,
        ranges: &[(u32, u32)],
        left: &mut u64,
    ) -> Vec<Option<(u64, usize)>> {
        ranges
            .iter()
            .map(|&(begin, end)| {
                let section = module.section_of_rva(begin)?;
                if !section.is_code {
                    return None;
                }
                let len = end
                    .saturating_sub(begin)
                    .min(section.end_rva() - begin)
                    .min(MAX_FUNCTION_DECODE_BYTES);
                if !spend_from(left, u64::from(len)) {
                    return None;
                }
                let va = module.base.checked_add(u64::from(begin))?;
                Some((va, len as usize))
            })
            .collect()
    }

    /// The ranges of a [`plan`](Self::plan) decoded, with no budget and no
    /// checkpoint: what [`Code::decode`] makes of each, before any tick.
    /// Pure, so a run of units is decoded on as many threads as there are.
    #[cfg_attr(
        all(not(feature = "parallel"), not(test)),
        expect(dead_code, reason = "units are decoded ahead under `parallel` only")
    )]
    pub fn decode_ahead(module: &Module<'_>, plan: &[Option<(u64, usize)>]) -> Vec<Option<Code>> {
        let never = Checkpoint::never();
        let mut stride = never.stride(u32::MAX);
        plan.iter()
            .map(|range| {
                let (va, len) = (*range)?;
                let bytes = module.bytes_at(va, len)?;
                Some(Code::decode(&bytes, va, module.is_64, &mut stride))
            })
            .collect()
    }

    /// [`decode_under`](Self::decode_under) with each range's code already
    /// decoded ([`decode_ahead`](Self::decode_ahead) of the
    /// [`plan`](Self::plan) of these `ranges`): the same diagnostics, the
    /// same charges to `budget`, the same ticks of `stride`, and the same
    /// unit.
    pub fn decode_replayed(
        module: &Module<'_>,
        ranges: &[(u32, u32)],
        budget: &DecodeBudget,
        sink: &mut Sink,
        stride: &mut Stride<'_, '_>,
        ahead: Vec<Option<Code>>,
    ) -> Unit {
        debug_assert_eq!(ahead.len(), ranges.len(), "a plan is one entry per range");
        let mut codes = Vec::new();
        for (&(begin, end), decoded) in ranges.iter().zip(ahead) {
            let Some(section) = module.section_of_rva(begin) else {
                continue;
            };
            if !section.is_code {
                continue;
            }
            let mut len = end.saturating_sub(begin).min(section.end_rva() - begin);
            if len > MAX_FUNCTION_DECODE_BYTES {
                sink.degraded(
                    diagnostics::POINTER_TABLE_CEILING,
                    "function decode cap",
                    format!("function at RVA {begin:#x}"),
                    format!(
                        "the range RVA {begin:#x}..{end:#x} is {} bytes; MAX_FUNCTION_DECODE_BYTES ({MAX_FUNCTION_DECODE_BYTES}) of it were decoded for jump tables",
                        end.saturating_sub(begin)
                    ),
                );
                len = MAX_FUNCTION_DECODE_BYTES;
            }
            if !budget.spend(u64::from(len)) {
                budget.skipped.set(budget.skipped.get() + 1);
                debug_assert!(
                    decoded.is_none(),
                    "the plan charged what the budget charges"
                );
                continue;
            }
            if module.base.checked_add(u64::from(begin)).is_none() {
                continue;
            }
            // `None` here is a range whose bytes the module could not lend
            // (`bytes_at`), which `decode_under` skips too.
            let Some(code) = decoded else {
                continue;
            };
            codes.push(code.replayed(stride));
        }
        Unit {
            codes,
            agree: Default::default(),
        }
    }

    pub fn has_dispatch(&self) -> bool {
        self.codes.iter().any(Code::has_dispatch)
    }

    pub fn calls(&self) -> impl Iterator<Item = u64> + '_ {
        self.codes.iter().flat_map(|c| c.calls.iter().copied())
    }

    /// Whether `va` is an instruction boundary of this unit's code.
    pub fn is_boundary(&self, va: u64) -> bool {
        self.codes.iter().any(|c| c.holds(va) && c.is_boundary(va))
    }

    /// Where the code says one function ends and the next begins: an
    /// unconditional transfer (`ret`, a direct `jmp`, a `jmp [rip+X]` tail
    /// call — not a dispatch through a register or an indexed slot, whose
    /// case blocks follow its padding), then a run of at least
    /// [`PADDING_RUN`] `int3`, then a 16-byte-aligned instruction — MSVC's
    /// inter-function padding (fix round 1, review I-5: the leaf bound
    /// from the code). As `(end, begin)`: the first `int3` and the aligned
    /// start after the run. A single `int3` after a no-return call is not
    /// padding, which is why the run has a minimum; a function whose end is
    /// already aligned leaves no padding and no boundary here (the other
    /// evidence then bounds it, or nothing does).
    pub fn padding_boundaries(&self) -> Vec<(u64, u64)> {
        let mut out = Vec::new();
        for code in &self.codes {
            let insns = &code.insns;
            let mut i = 0;
            while i < insns.len() {
                // An indirect jump through a register or an indexed slot is
                // a dispatch — MSVC pads it with `int3` up to the aligned
                // case blocks that follow, still inside the function
                // (kernelbase: `jmp rax; int3 x4; case 0`, fix round 2,
                // review N-1). Only a jump through a fixed slot
                // (`jmp [rip+X]`, a tail call) ends one.
                let insn = &insns[i];
                let transfer = match insn.flow_control() {
                    FlowControl::Return | FlowControl::UnconditionalBranch => true,
                    FlowControl::IndirectBranch => {
                        insn.op0_kind() == OpKind::Memory
                            && insn.memory_index() == Register::None
                            && matches!(insn.memory_base(), Register::RIP | Register::None)
                    }
                    _ => false,
                };
                if !transfer {
                    i += 1;
                    continue;
                }
                let mut j = i + 1;
                while j < insns.len() && insns[j].mnemonic() == Mnemonic::Int3 {
                    j += 1;
                }
                let run = j - i - 1;
                if run >= PADDING_RUN
                    && let Some(next) = insns.get(j)
                    && next.ip() % 16 == 0
                {
                    out.push((insns[i + 1].ip(), next.ip()));
                }
                i = j.max(i + 1);
            }
        }
        out
    }
}

/// The shortest `int3` run read as inter-function padding.
const PADDING_RUN: usize = 2;

// ===========================================================================
// Addresses
// ===========================================================================

/// Whether a call may change `register`: the Win64 volatile registers
/// (`rax`, `rcx`, `rdx`, `r8`–`r11`) and the x86 ones (`eax`, `ecx`, `edx`).
fn volatile(register: Register) -> bool {
    matches!(
        register.full_register(),
        Register::RAX
            | Register::RCX
            | Register::RDX
            | Register::R8
            | Register::R9
            | Register::R10
            | Register::R11
            | Register::EAX
            | Register::ECX
            | Register::EDX
    )
}

/// A memory displacement as the signed offset it adds: iced sign-extends a
/// 64-bit mode displacement to 64 bits, and hands a 32-bit mode one back as
/// the 32-bit address value, so the latter is re-read as an `i32`.
fn displacement(instruction: &Instruction, is_64: bool) -> i64 {
    if is_64 {
        instruction.memory_displacement64() as i64
    } else {
        i64::from(instruction.memory_displacement64() as u32 as i32)
    }
}

/// A memory displacement used as an absolute address (no base register):
/// on x86 the 32-bit VA at the pointer base, moved to the mapped base.
fn absolute_displacement(module: &Module<'_>, instruction: &Instruction) -> u64 {
    if module.is_64 {
        instruction.memory_displacement64()
    } else {
        instruction.memory_displacement64() & 0xFFFF_FFFF
    }
}

/// The address an instruction writes into its destination register, when
/// it is one of the three shapes an address is set by.
fn address_value(module: &Module<'_>, instruction: &Instruction) -> Option<u64> {
    match instruction.mnemonic() {
        Mnemonic::Lea if instruction.memory_base() == Register::RIP => {
            Some(instruction.ip_rel_memory_address())
        }
        Mnemonic::Lea
            if instruction.memory_base() == Register::None
                && instruction.memory_index() == Register::None =>
        {
            Some(absolute_displacement(module, instruction))
        }
        Mnemonic::Mov
            if matches!(
                instruction.op1_kind(),
                OpKind::Immediate32 | OpKind::Immediate64 | OpKind::Immediate32to64
            ) =>
        {
            Some(instruction.immediate(1))
        }
        _ => None,
    }
}

/// The value an address register holds at `before` in `unit.codes[c]` (see
/// the module doc for the three rules).
fn address_of(
    module: &Module<'_>,
    unit: &Unit,
    c: usize,
    register: Register,
    start: usize,
    before: usize,
) -> Option<u64> {
    let code = &unit.codes[c];
    if let Some(index) = code.last_write(register, start, before) {
        return address_value(module, &code.insns[index]);
    }
    if volatile(register) {
        let index = code.last_write(register, 0, start)?;
        // No call between the write and the run.
        let last_call = *code.index().last_call.get(start.checked_sub(1)?)?;
        if last_call != NONE && last_call as usize > index {
            return None;
        }
        return address_value(module, &code.insns[index]);
    }
    let bit = gpr_bit(register);
    if bit == 0 {
        return None;
    }
    *unit.agree[bit.trailing_zeros() as usize].get_or_init(|| {
        let mut value = None;
        for code in &unit.codes {
            for &index in &code.index().writers[bit.trailing_zeros() as usize] {
                let instruction = &code.insns[index as usize];
                if instruction.mnemonic() == Mnemonic::Pop {
                    continue;
                }
                let this = address_value(module, instruction)?;
                if value.is_some_and(|v| v != this) {
                    return None;
                }
                value = Some(this);
            }
        }
        value
    })
}

/// Whether `instruction` reads a table entry: a memory operand with an
/// index register scaled by 4 or 8.
fn indexed_load(instruction: &Instruction) -> bool {
    (0..instruction.op_count()).any(|op| instruction.op_kind(op) == OpKind::Memory)
        && instruction.memory_index() != Register::None
        && matches!(instruction.memory_index_scale(), 4 | 8)
}

fn offset(value: u64, by: i64) -> Option<u64> {
    value.checked_add_signed(by)
}

// ===========================================================================
// The load
// ===========================================================================

/// Why a dispatch site did not become a table.
pub(crate) enum SiteError {
    /// The jump's value is not built from an indexed load.
    NotTable,
    /// An indexed load feeds the jump, but the shape did not complete.
    Undecoded(String),
    /// A ceiling.
    Ceiling(String),
    /// The table runs past its section.
    PastSection(String),
    /// A byte of the table the module's source does not hold (task
    /// ARCH-AUDIT-3d): not read, never checked or held from zeros.
    NotHeld(String),
    /// Not a jump table of this function.
    Outside(String),
    /// Not read: the image's table read budget
    /// ([`MAX_JUMP_TABLE_ENTRIES_READ_PER_IMAGE`]) would be passed. Counted
    /// by the registry and named once (`PE0063`), not per site.
    Unread,
    /// The image is refused whole.
    Fatal(PointerTablesError),
}

/// Where the table is and how its entries encode their targets.
struct Load {
    table: u64,
    entries: JumpEntryKind,
    entry_width: u8,
    /// The register that indexes the jump table.
    index: Register,
    /// The instruction that uses `index`.
    at: usize,
    /// The image base was inferred from the MSVC idiom, not seen set.
    base_inferred: bool,
}

/// The load feeding `jmp register` at `at`.
fn load_for_register(
    module: &Module<'_>,
    unit: &Unit,
    c: usize,
    start: usize,
    register: Register,
    at: usize,
) -> Result<Load, SiteError> {
    let code = &unit.codes[c];
    let undecoded = |why: &str| SiteError::Undecoded(why.to_string());
    let def = code
        .last_write(register, start, at)
        .ok_or(SiteError::NotTable)?;
    let instruction = &code.insns[def];
    match instruction.mnemonic() {
        Mnemonic::Add
            if instruction.op0_kind() == OpKind::Register
                && instruction.op1_kind() == OpKind::Register =>
        {
            let left = instruction.op0_register();
            let right = instruction.op1_register();
            let mut table_shaped = false;
            for (address_register, entry_register) in [(right, left), (left, right)] {
                let Some(load) = code.last_write(entry_register, start, def) else {
                    continue;
                };
                let entry = &code.insns[load];
                if !indexed_load(entry) || entry.memory_index_scale() != 4 {
                    continue;
                }
                table_shaped = true;
                let Some(address) = address_of(module, unit, c, address_register, start, def)
                else {
                    // MSVC's x64 idiom with the base set out of sight (see
                    // the module doc): read on the hypothesis, marked.
                    if module.is_64
                        && entry.mnemonic() == Mnemonic::Mov
                        && entry.memory_base().full_register() == address_register.full_register()
                        && u64::try_from(displacement(entry, true))
                            .is_ok_and(|rva| rva > 0 && rva < u64::from(module.size_of_image))
                    {
                        return Ok(Load {
                            table: offset(module.base, displacement(entry, true))
                                .ok_or_else(|| undecoded("the table address overflows"))?,
                            entries: JumpEntryKind::RvaFromImageBase,
                            entry_width: 4,
                            index: entry.memory_index(),
                            at: load,
                            base_inferred: true,
                        });
                    }
                    continue;
                };
                let base_value = match entry.memory_base() {
                    Register::None => None,
                    base => address_of(module, unit, c, base, start, load),
                };
                if base_value != Some(address) {
                    continue;
                }
                let disp = displacement(entry, module.is_64);
                return match entry.mnemonic() {
                    Mnemonic::Mov | Mnemonic::Movsxd if address == module.base => Ok(Load {
                        table: offset(address, disp)
                            .ok_or_else(|| undecoded("the table address overflows"))?,
                        entries: JumpEntryKind::RvaFromImageBase,
                        entry_width: 4,
                        index: entry.memory_index(),
                        at: load,
                        base_inferred: false,
                    }),
                    Mnemonic::Movsxd if disp == 0 => Ok(Load {
                        table: address,
                        entries: JumpEntryKind::RelativeToTable,
                        entry_width: 4,
                        index: entry.memory_index(),
                        at: load,
                        base_inferred: false,
                    }),
                    _ => Err(undecoded(
                        "an entry added to an address that is neither the image base nor the table the entry was read from",
                    )),
                };
            }
            if table_shaped {
                Err(undecoded(
                    "a table entry is added to a register whose value the code before the jump does not settle to the image base or to the table",
                ))
            } else {
                Err(SiteError::NotTable)
            }
        }
        Mnemonic::Mov if instruction.op1_kind() == OpKind::Memory && indexed_load(instruction) => {
            memory_load(module, unit, c, start, instruction, def)
        }
        _ => Err(SiteError::NotTable),
    }
}

/// A load `[base + index*scale + disp]` of a pointer-sized entry (an
/// absolute table), at `at` — the `mov r, [..]` or the memory-indirect
/// jump itself.
fn memory_load(
    module: &Module<'_>,
    unit: &Unit,
    c: usize,
    start: usize,
    instruction: &Instruction,
    at: usize,
) -> Result<Load, SiteError> {
    let undecoded = |why: &str| SiteError::Undecoded(why.to_string());
    let width = module.width() as u32;
    if instruction.memory_index_scale() != width {
        return Err(undecoded(
            "a table load whose scale is not the pointer width",
        ));
    }
    let disp = displacement(instruction, module.is_64);
    let table = match instruction.memory_base() {
        Register::None => absolute_displacement(module, instruction),
        Register::RIP => return Err(undecoded("a RIP-relative load cannot carry an index")),
        base => {
            let address = address_of(module, unit, c, base, start, at)
                .ok_or_else(|| undecoded("the load's base register holds no known address"))?;
            offset(address, disp).ok_or_else(|| undecoded("the table address overflows"))?
        }
    };
    Ok(Load {
        table,
        entries: if module.is_64 {
            JumpEntryKind::Absolute64
        } else {
            JumpEntryKind::Absolute32
        },
        entry_width: width as u8,
        index: instruction.memory_index(),
        at,
        base_inferred: false,
    })
}

// ===========================================================================
// The guard
// ===========================================================================

/// The guard on the index.
struct Guard {
    register: Register,
    bias: i64,
    bound: u32,
    signed: bool,
    source: BoundSource,
}

fn is_immediate(kind: OpKind) -> bool {
    matches!(
        kind,
        OpKind::Immediate8
            | OpKind::Immediate8to16
            | OpKind::Immediate8to32
            | OpKind::Immediate8to64
            | OpKind::Immediate16
            | OpKind::Immediate32
            | OpKind::Immediate32to64
            | OpKind::Immediate64
    )
}

/// An immediate as the signed value the operation uses at its own width.
fn immediate_value(instruction: &Instruction, operand: u32) -> i64 {
    let raw = instruction.immediate(operand);
    let width = if instruction.op0_kind() == OpKind::Memory {
        instruction.memory_size().size()
    } else {
        instruction.op0_register().size()
    };
    match width {
        1 => i64::from(raw as u8 as i8),
        2 => i64::from(raw as u16 as i16),
        4 => i64::from(raw as u32 as i32),
        _ => raw as i64,
    }
}

/// The value mask of a width in bytes (the bound compared unsigned).
fn mask_of_width(width: usize) -> u64 {
    match width {
        1 => 0xFF,
        2 => 0xFFFF,
        4 => 0xFFFF_FFFF,
        _ => u64::MAX,
    }
}

/// The bound a condition sets on a compared value `limit`: `ja`/`jae` jump
/// *away* from the table, `jbe`/`jb` jump *to* it (SDM Vol. 2, Jcc: JAE
/// jumps when CF = 0, JB when CF = 1 — so both leave `limit − 1` as the last
/// position that reaches the table).
fn condition_bound(away: bool, condition: ConditionCode, limit: u64) -> Option<u64> {
    match (away, condition) {
        (true, ConditionCode::a) | (false, ConditionCode::be) => Some(limit),
        (true, ConditionCode::ae) | (false, ConditionCode::b) => limit.checked_sub(1),
        _ => None,
    }
}

/// The bound a `cmp current, imm` at `cmp` sets when `branch` is the
/// conditional jump that uses it.
fn bound_of(code: &Code, cmp: usize, current: Register, away: bool, branch: usize) -> Option<u64> {
    let instruction = &code.insns[cmp];
    if instruction.mnemonic() != Mnemonic::Cmp
        || instruction.op0_kind() != OpKind::Register
        || instruction.op0_register().full_register() != current.full_register()
        || !is_immediate(instruction.op1_kind())
    {
        return None;
    }
    let jump = code.insns.get(branch)?;
    if !jump.is_jcc_short_or_near() {
        return None;
    }
    let limit =
        immediate_value(instruction, 1) as u64 & mask_of_width(instruction.op0_register().size());
    condition_bound(away, jump.condition_code(), limit)
}

/// A flag-setting comparison of *some* register with an immediate — `cmp`
/// or `sub` — that the `ja`/`jae` after it turns into a bound.
fn flag_bound(code: &Code, at: usize) -> Option<(Register, u64)> {
    let instruction = &code.insns[at];
    if !matches!(instruction.mnemonic(), Mnemonic::Cmp | Mnemonic::Sub)
        || instruction.op0_kind() != OpKind::Register
        || !is_immediate(instruction.op1_kind())
    {
        return None;
    }
    let jump = code.insns.get(at + 1)?;
    if !jump.is_jcc_short_or_near() {
        return None;
    }
    let register = instruction.op0_register();
    let limit = immediate_value(instruction, 1) as u64 & mask_of_width(register.size());
    Some((
        register,
        condition_bound(true, jump.condition_code(), limit)?,
    ))
}

/// Whether two instructions' memory operands name the same bytes.
fn same_memory(a: &Instruction, b: &Instruction) -> bool {
    a.memory_base() == b.memory_base()
        && a.memory_index() == b.memory_index()
        && a.memory_index_scale() == b.memory_index_scale()
        && a.memory_displacement64() == b.memory_displacement64()
        && a.memory_size().size() == b.memory_size().size()
}

/// The bound a `cmp [slot], imm` sets (the unoptimised shape).
fn bound_of_slot(code: &Code, cmp: usize, slot: &Instruction, branch: usize) -> Option<u64> {
    let instruction = &code.insns[cmp];
    if instruction.mnemonic() != Mnemonic::Cmp
        || instruction.op0_kind() != OpKind::Memory
        || !is_immediate(instruction.op1_kind())
        || !same_memory(instruction, slot)
    {
        return None;
    }
    let jump = code.insns.get(branch)?;
    if !jump.is_jcc_short_or_near() {
        return None;
    }
    let limit = instruction.immediate(1) & mask_of_width(instruction.memory_size().size());
    condition_bound(true, jump.condition_code(), limit)
}

fn guard_of(code: &Code, start: usize, register: Register, at: usize) -> Result<Guard, SiteError> {
    let undecoded = |why: String| SiteError::Undecoded(why);
    let mut current = register;
    let mut bias: i64 = 0;
    let mut bound: Option<(u64, BoundSource)> = None;
    let mut signed = false;
    let mut start = start;
    let mut index = at;
    let mut hopped = false;
    let mut slot: Option<Instruction> = None;
    let mut pending: Vec<(Register, u64)> = Vec::new();
    let take_pending = |pending: &mut Vec<(Register, u64)>, register: Register| {
        let found = pending
            .iter()
            .position(|(r, _)| r.full_register() == register.full_register())?;
        Some((pending.remove(found).1, BoundSource::SpilledRegister))
    };
    loop {
        if let Some(load) = slot
            && index > start
        {
            index -= 1;
            let instruction = &code.insns[index];
            pending.retain(|(r, _)| !code.writes(index, *r));
            if bound.is_none()
                && let Some(limit) = bound_of_slot(code, index, &load, index + 1)
            {
                bound = Some((limit, BoundSource::StackSlot));
                continue;
            }
            if bound.is_none()
                && let Some(compared) = flag_bound(code, index)
            {
                pending.push(compared);
                continue;
            }
            if instruction.op0_kind() != OpKind::Memory || !same_memory(instruction, &load) {
                continue;
            }
            match instruction.mnemonic() {
                Mnemonic::Mov if instruction.op1_kind() == OpKind::Register => {
                    current = instruction.op1_register();
                    slot = None;
                    if bound.is_none() {
                        bound = take_pending(&mut pending, current);
                    }
                }
                Mnemonic::Sub | Mnemonic::Add
                    if is_immediate(instruction.op1_kind()) && bound.is_some() =>
                {
                    let value = immediate_value(instruction, 1);
                    bias = if instruction.mnemonic() == Mnemonic::Sub {
                        bias.checked_add(value)
                    } else {
                        bias.checked_sub(value)
                    }
                    .ok_or_else(|| undecoded("the bias overflows".to_string()))?;
                }
                _ => break,
            }
            continue;
        }
        if slot.is_some() {
            break;
        }
        if index == start {
            if bound.is_some() || hopped {
                break;
            }
            hopped = true;
            let target = code.insns[start].ip();
            let hop = code
                .index()
                .branches_to
                .get(&target)
                .into_iter()
                .flatten()
                .copied()
                .find_map(|branch| {
                    let branch = branch as usize;
                    let cmp = branch.checked_sub(1)?;
                    bound_of(code, cmp, current, false, branch).map(|limit| (cmp, limit))
                });
            let Some((cmp, limit)) = hop else {
                break;
            };
            bound = Some((limit, BoundSource::CompareToBlock));
            index = cmp;
            start = code.block_start(cmp);
            continue;
        }
        index -= 1;
        let instruction = &code.insns[index];
        pending.retain(|(r, _)| !code.writes(index, *r));
        if bound.is_none()
            && let Some(limit) = bound_of(code, index, current, true, index + 1)
        {
            bound = Some((limit, BoundSource::Compare));
            current = instruction.op0_register();
            continue;
        }
        if bound.is_none()
            && let Some(compared) = flag_bound(code, index)
            && compared.0.full_register() != current.full_register()
        {
            pending.push(compared);
            continue;
        }
        if !code.writes(index, current) {
            continue;
        }
        let before = current;
        let op1_register = instruction.op1_kind() == OpKind::Register;
        let masked = matches!(bound, Some((_, BoundSource::Mask)));
        let biasing = matches!(
            instruction.mnemonic(),
            Mnemonic::Sub | Mnemonic::Add | Mnemonic::Dec | Mnemonic::Inc | Mnemonic::Lea
        );
        if masked && biasing {
            return Err(undecoded(
                "the index is biased before a mask bounds it, so no single bias maps table positions to case values".to_string(),
            ));
        }
        match instruction.mnemonic() {
            Mnemonic::Mov | Mnemonic::Movsxd | Mnemonic::Movzx | Mnemonic::Movsx
                if bound.is_none()
                    && instruction.op1_kind() == OpKind::Memory
                    && instruction.memory_base() != Register::RIP =>
            {
                slot = Some(*instruction);
            }
            Mnemonic::And
                if bound.is_none()
                    && instruction.op0_kind() == OpKind::Register
                    && is_immediate(instruction.op1_kind())
                    && immediate_value(instruction, 1) >= 0 =>
            {
                bound = Some((immediate_value(instruction, 1) as u64, BoundSource::Mask));
                current = instruction.op0_register();
            }
            Mnemonic::Mov if op1_register => current = instruction.op1_register(),
            Mnemonic::Movzx | Mnemonic::Movsx | Mnemonic::Movsxd if op1_register => {
                if instruction.mnemonic() != Mnemonic::Movzx {
                    signed = true;
                }
                current = instruction.op1_register();
            }
            Mnemonic::Cdqe | Mnemonic::Cwde => {
                signed = true;
                current = if instruction.mnemonic() == Mnemonic::Cdqe {
                    Register::EAX
                } else {
                    Register::AX
                };
            }
            Mnemonic::Sub | Mnemonic::Add if is_immediate(instruction.op1_kind()) => {
                if bound.is_none() {
                    return Err(undecoded(
                        "the index is biased after the bound check".to_string(),
                    ));
                }
                let value = immediate_value(instruction, 1);
                bias = if instruction.mnemonic() == Mnemonic::Sub {
                    bias.checked_add(value)
                } else {
                    bias.checked_sub(value)
                }
                .ok_or_else(|| undecoded("the bias overflows".to_string()))?;
            }
            Mnemonic::Dec | Mnemonic::Inc if instruction.op0_kind() == OpKind::Register => {
                if bound.is_none() {
                    return Err(undecoded(
                        "the index is biased after the bound check".to_string(),
                    ));
                }
                bias = if instruction.mnemonic() == Mnemonic::Dec {
                    bias.checked_add(1)
                } else {
                    bias.checked_sub(1)
                }
                .ok_or_else(|| undecoded("the bias overflows".to_string()))?;
            }
            Mnemonic::Lea
                if instruction.memory_index() == Register::None
                    && !matches!(instruction.memory_base(), Register::None | Register::RIP) =>
            {
                if bound.is_none() {
                    return Err(undecoded(
                        "the index is biased after the bound check".to_string(),
                    ));
                }
                bias = bias
                    .checked_sub(displacement(instruction, code.is_64))
                    .ok_or_else(|| undecoded("the bias overflows".to_string()))?;
                current = instruction.memory_base();
            }
            _ => break,
        }
        if bound.is_none() && current.full_register() != before.full_register() {
            bound = take_pending(&mut pending, current);
        }
    }
    let (bound, source) = bound.ok_or_else(|| {
        undecoded(format!(
            "no `cmp {}, imm` with a `ja`/`jae` after it, or a `jbe`/`jb` to the table's block, bounds the index",
            register_name(current)
        ))
    })?;
    let bound = u32::try_from(bound)
        .map_err(|_| undecoded(format!("the bound {bound:#x} does not fit an index")))?;
    Ok(Guard {
        register: current,
        bias,
        bound,
        signed: signed || bias < 0,
        source,
    })
}

/// The register's name as the fixture spells it (`ecx`, `r8d`, `cl`).
pub(crate) fn register_name(register: Register) -> String {
    format!("{register:?}").to_lowercase()
}

/// The byte index table a jump-table index was loaded from, when it was:
/// `(index table VA, the register that indexes it, the load)`.
fn byte_index_table(
    module: &Module<'_>,
    unit: &Unit,
    c: usize,
    start: usize,
    index: Register,
    before: usize,
) -> Option<(u64, Register, usize)> {
    let code = &unit.codes[c];
    let def = code.last_write(index, start, before)?;
    let instruction = &code.insns[def];
    if instruction.mnemonic() != Mnemonic::Movzx
        || instruction.op1_kind() != OpKind::Memory
        || instruction.memory_size().size() != 1
        || instruction.memory_base() == Register::RIP
    {
        return None;
    }
    let base = instruction.memory_base();
    let register = instruction.memory_index();
    let (at, register) = match (base, register) {
        (Register::None, Register::None) => return None,
        (_, register) if register != Register::None => {
            if instruction.memory_index_scale() != 1 {
                return None;
            }
            let at = if base == Register::None {
                absolute_displacement(module, instruction)
            } else {
                offset(
                    address_of(module, unit, c, base, start, def)?,
                    displacement(instruction, module.is_64),
                )?
            };
            (at, register)
        }
        (base, _) => (absolute_displacement(module, instruction), base),
    };
    Some((at, register, def))
}

// ===========================================================================
// Sites, then tables
// ===========================================================================

/// When the instruction at `target` is `jmp reg` — a retpoline switch stub
/// (`__guard_retpoline_switchtable_jump_rax`) — the register and the
/// stub's jump address.
fn stub_register(module: &Module<'_>, target: u64) -> Option<(Register, u64)> {
    let bytes = module
        .bytes_at(target, 3)
        .or_else(|| module.bytes_at(target, 2))?;
    let bitness = if module.is_64 { 64 } else { 32 };
    let mut decoder = Decoder::with_ip(bitness, &bytes, target, DecoderOptions::NONE);
    let stub = decoder.decode();
    (stub.flow_control() == FlowControl::IndirectBranch && stub.op0_kind() == OpKind::Register)
        .then(|| (stub.op0_register(), target))
}

/// A resolved dispatch site, before its table is read.
struct Plan {
    site: u64,
    stub: Option<(Register, u64)>,
    load: Load,
    index_table: Option<u64>,
    guard: Guard,
    extent: Arc<FunctionExtent>,
}

/// What analysing one unit found.
#[derive(Default)]
pub(crate) struct Counts {
    pub undecoded: usize,
    pub not_tables: usize,
    pub refused: usize,
}

/// The image's jump tables, registered by `(address, kind)`.
pub(crate) struct Registry<'b> {
    budget: &'b TableBudget,
    by_key: HashMap<(u64, JumpTableKind), usize>,
    tables: Vec<Building>,
    /// Each table's check against each extent it was held to.
    checked: HashMap<(u64, JumpTableKind, Arc<FunctionExtent>), Checked>,
    /// Table entries decoded — each entry checked against a function, each
    /// entry held as a target, each byte of an index table read — counted
    /// at the decode: the scan's work on tables, which the summary states
    /// (`PE0064`), and never more than `read_cap`.
    entries_read: u64,
    /// [`MAX_JUMP_TABLE_ENTRIES_READ_PER_IMAGE`].
    read_cap: u64,
    /// Dispatch sites not read because the read budget would be passed.
    unread_sites: usize,
}

struct Building {
    va: u64,
    kind: JumpTableKind,
    entry_width: u8,
    slots: Vec<u64>,
    sites: Vec<JumpSite>,
    ended_by: TableEnd,
    /// The exact byte extent read, for the data scan's claims.
    index_extent: Option<(u64, u64)>,
}

impl<'b> Registry<'b> {
    pub fn new(budget: &'b TableBudget) -> Self {
        Registry {
            budget,
            by_key: HashMap::new(),
            tables: Vec::new(),
            checked: HashMap::new(),
            entries_read: 0,
            read_cap: MAX_JUMP_TABLE_ENTRIES_READ_PER_IMAGE,
            unread_sites: 0,
        }
    }

    /// Reserve `n` decodes against the image's read budget before making
    /// them; a site that would pass it is not read (review N-1 of re-review
    /// 3: many functions re-reading one refused table cost nothing else).
    fn reserve(&mut self, n: u64) -> Result<(), SiteError> {
        if self.entries_read.saturating_add(n) > self.read_cap {
            self.unread_sites += 1;
            return Err(SiteError::Unread);
        }
        Ok(())
    }

    /// The dispatch sites not read once the read budget was spent, and the
    /// budget: for the `PE0063` the scan names it with.
    pub fn unread(&self) -> Option<(usize, u64)> {
        (self.unread_sites > 0).then_some((self.unread_sites, self.read_cap))
    }

    /// Table entries decoded so far, to check them against a function or to
    /// hold them as targets.
    pub fn entries_read(&self) -> u64 {
        self.entries_read
    }

    /// Every byte range read (tables and index tables), for the claims.
    pub fn claimed(&self) -> Vec<(u64, u64)> {
        let mut out = Vec::new();
        for t in &self.tables {
            out.push((t.va, t.va + u64::from(t.entry_width) * t.slots.len() as u64));
            out.extend(t.index_extent);
        }
        out
    }

    pub fn into_tables(self, module: &Module<'_>) -> Vec<PtrTable> {
        self.tables
            .into_iter()
            .map(|mut t| {
                t.sites.sort_by_key(|s| s.index.dispatch_site);
                let holes = t
                    .slots
                    .iter()
                    .enumerate()
                    .filter(|(_, v)| **v == 0)
                    .map(|(i, _)| i as u32)
                    .collect();
                let section = module.section_of(t.va);
                PtrTable {
                    va: t.va,
                    header_va: t.va,
                    slots: t.slots,
                    shape: TableShape::JumpTable {
                        kind: t.kind,
                        sites: t.sites,
                        holes,
                    },
                    ended_by: t.ended_by,
                    section: section.map(|s| s.name.clone()).unwrap_or_default(),
                    writable: section.is_some_and(|s| s.writable),
                }
            })
            .collect()
    }
}

/// How a site's extent is found, per unit.
pub(crate) enum Extents<'x> {
    /// `.pdata` vouches: one extent for every site.
    Pdata(Vec<(u64, u64)>),
    /// The caller's range.
    Caller((u64, u64)),
    /// Code no `RUNTIME_FUNCTION` covers: the nearest function starts the
    /// evidence states around each site.
    Between(&'x dyn Fn(u64) -> ((u64, ExtentEvidence), (u64, ExtentEvidence))),
}

/// The extent of the site at `site` reading the table at `table`: the
/// unit's rule, clipped to the dispatch's code section and — when the table
/// follows the dispatch in that section — to the table.
///
/// A `.pdata` extent is the unit's, the same for every site of it, and is
/// built once per unit and shared (`pdata_extent`): cloned per site, a
/// function of `R` chained fragments with `S` dispatch sites held `S × R`
/// ranges in its plans and its check keys at once — 5.7 MB for a 90 KB
/// image of 720 fragments and 450 dispatches (task FUZZ fix round 2, the
/// `pointer_tables` target).
fn extent_of(
    module: &Module<'_>,
    extents: &Extents<'_>,
    pdata_extent: &OnceCell<Arc<FunctionExtent>>,
    site: u64,
    table: u64,
) -> Arc<FunctionExtent> {
    let (mut range, mut begin, mut end) = match extents {
        Extents::Pdata(ranges) => {
            return pdata_extent
                .get_or_init(|| {
                    Arc::new(FunctionExtent::Pdata {
                        ranges: ranges.clone(),
                    })
                })
                .clone();
        }
        Extents::Caller(range) => (*range, ExtentEvidence::Caller, ExtentEvidence::Caller),
        Extents::Between(between) => {
            let ((b, be), (e, ee)) = between(site);
            ((b, e), be, ee)
        }
    };
    if let Some(section) = module.section_of(site) {
        let start = module.base.saturating_add(u64::from(section.rva));
        let stop = module.base.saturating_add(u64::from(section.end_rva()));
        if range.0 < start {
            range.0 = start;
            begin = ExtentEvidence::Section;
        }
        if range.1 > stop {
            range.1 = stop;
            end = ExtentEvidence::Section;
        }
        if table > site
            && table < range.1
            && module.section_of(table).map(|s| s.rva) == Some(section.rva)
        {
            range.1 = table;
            end = ExtentEvidence::Table;
        }
    }
    Arc::new(FunctionExtent::Derived { range, begin, end })
}

/// Resolve one dispatch site.
fn plan_site(
    module: &Module<'_>,
    unit: &Unit,
    c: usize,
    at: usize,
    stub: Option<(Register, u64)>,
    extents: &Extents<'_>,
    pdata_extent: &OnceCell<Arc<FunctionExtent>>,
) -> Result<Plan, SiteError> {
    let code = &unit.codes[c];
    let site = &code.insns[at];
    let start = code.block_start(at);
    let load = match stub {
        Some((register, _)) => load_for_register(module, unit, c, start, register, at)?,
        None if site.op0_kind() == OpKind::Register => {
            load_for_register(module, unit, c, start, site.op0_register(), at)?
        }
        None => memory_load(module, unit, c, start, site, at)?,
    };
    let index_table = byte_index_table(module, unit, c, start, load.index, load.at);
    let (guard_register, guard_at) = match index_table {
        Some((_, register, at)) => (register, at),
        None => (load.index, load.at),
    };
    let guard = guard_of(code, start, guard_register, guard_at)?;
    let positions = u64::from(guard.bound) + 1;
    if positions > MAX_JUMP_TABLE_ENTRIES as u64 {
        return Err(SiteError::Ceiling(format!(
            "the dispatch at {:#x} bounds its index at {positions} entries, above MAX_JUMP_TABLE_ENTRIES ({MAX_JUMP_TABLE_ENTRIES}); the table was not read",
            site.ip()
        )));
    }
    Ok(Plan {
        site: site.ip(),
        stub,
        extent: extent_of(module, extents, pdata_extent, site.ip(), load.table),
        load,
        index_table: index_table.map(|(va, _, _)| va),
        guard,
    })
}

fn decode_entry(module: &Module<'_>, entries: JumpEntryKind, table: u64, chunk: &[u8]) -> u64 {
    if chunk.iter().all(|&b| b == 0) {
        return 0;
    }
    let target = match entries {
        JumpEntryKind::RvaFromImageBase => module
            .base
            .checked_add(u64::from(u32::from_le_bytes(chunk.try_into().unwrap()))),
        JumpEntryKind::RelativeToTable => {
            table.checked_add_signed(i64::from(i32::from_le_bytes(chunk.try_into().unwrap())))
        }
        JumpEntryKind::Absolute32 => Some(u64::from(u32::from_le_bytes(chunk.try_into().unwrap()))),
        JumpEntryKind::Absolute64 => Some(u64::from_le_bytes(chunk.try_into().unwrap())),
    };
    // An address that overflows is outside every function.
    target.unwrap_or(u64::MAX)
}

/// What one table entry weighs on the decode stride, in decoded bytes: a
/// decoded byte with instruction info is about 25 ns, an entry's check —
/// its decode, the extent test and the binary search for an instruction
/// boundary — about 200 ns, so eight bytes; thirty-two is the margin (fix
/// round 2: one function's sites over its tables held the probe off for
/// 55 ms on a loaded host, every millisecond the thread's own CPU time).
const ENTRY_WEIGHT: u64 = 32;

/// `stride` ticked by one table entry — [`ENTRY_WEIGHT`] bytes — **inside**
/// the entry loops, so the asks follow the entries (fix round 3, R2: a
/// whole table charged before its loop was one poll for up to 65,536
/// checks, 13 ms in one piece); the cancel is carried as the fatal refusal
/// every caller propagates.
fn tick_entry(stride: &mut Stride<'_, '_>) -> Result<(), SiteError> {
    if stride.tick_by(ENTRY_WEIGHT as u32) {
        return Err(SiteError::Fatal(PointerTablesError::Cancelled));
    }
    Ok(())
}

/// Read the table a plan names, hold it to the function, and register it.
fn finish_site(
    module: &Module<'_>,
    unit: &Unit,
    plan: Plan,
    next_table: Option<u64>,
    registry: &mut Registry<'_>,
    stride: &mut Stride<'_, '_>,
) -> Result<(), SiteError> {
    let Plan {
        site,
        stub,
        load,
        index_table,
        guard,
        extent,
    } = plan;
    let positions = u64::from(guard.bound) + 1;
    let width = u64::from(load.entry_width);
    // How many jump-table entries the bound reaches.
    let (mut entries, kind, index_extent) = match index_table {
        Some(index_at) => {
            not_held(module, index_at, positions, "byte index table", site)?;
            let bytes = module.bytes_at(index_at, positions as usize).ok_or_else(|| {
                SiteError::PastSection(format!(
                    "the byte index table at {index_at:#x} ({positions} bytes) of the dispatch at {site:#x} runs past the end of the section that holds it"
                ))
            })?;
            registry.reserve(positions)?;
            registry.entries_read += bytes.len() as u64;
            let entries = u64::from(bytes.iter().copied().max().unwrap_or(0)) + 1;
            (
                entries,
                JumpTableKind::ByteIndexed {
                    index_table_va: index_at,
                    index_len: positions as u32,
                    entries: load.entries,
                },
                Some((index_at, index_at + positions)),
            )
        }
        None => (
            positions,
            match load.entries {
                JumpEntryKind::RvaFromImageBase => JumpTableKind::RvaFromImageBase,
                JumpEntryKind::RelativeToTable => JumpTableKind::RelativeToTable,
                JumpEntryKind::Absolute32 => JumpTableKind::Absolute32,
                JumpEntryKind::Absolute64 => JumpTableKind::Absolute64,
            },
            None,
        ),
    };
    // The next table of the same function.
    let mut ended_by = TableEnd::Bound {
        entries: entries as u32,
    };
    if let Some(next) = next_table
        && next > load.table
        && next < load.table.saturating_add(entries * width)
    {
        if guard.source.is_exact() {
            return Err(SiteError::Outside(format!(
                "the table at {:#x} read by the dispatch at {site:#x} has an exact bound of {entries} entries, which runs into the table at {next:#x} another dispatch of the same function reads: not a jump table by the bound",
                load.table
            )));
        }
        entries = (next - load.table) / width;
        ended_by = TableEnd::NextTable { at: next };
    }
    if entries == 0 {
        return Err(SiteError::Outside(format!(
            "the table at {:#x} read by the dispatch at {site:#x} holds no entry before the next table",
            load.table
        )));
    }
    let key = (load.table, kind.clone());
    let existing = registry.by_key.get(&key).copied();
    let have = existing.map_or(0, |i| registry.tables[i].slots.len() as u64);
    // The table is read and held to this extent once, incrementally: a
    // later site of the same `(table, kind, extent)` whose bound lies inside
    // what was checked takes the answer from that check, and one whose bound
    // reaches further checks only the entries past it (review C-1, the work
    // half: in round 1 every one of N sites re-read and re-checked a
    // 65,536-entry table; in round 2 a site whose bound was one above the
    // last still did). The extent is part of the key: a table valid for one
    // function says nothing about another's dispatch over it.
    let check_key = (load.table, kind.clone(), extent.clone());
    let known = registry.checked.get(&check_key).copied();
    let check = match known {
        Some(check) if check.covers(entries) => check,
        _ => {
            let length = entries * width;
            not_held(module, load.table, length, "jump table", site)?;
            let bytes = module.bytes_at(load.table, length as usize).ok_or_else(|| {
                SiteError::PastSection(format!(
                    "the jump table at {:#x} ({entries} entries of {width} bytes) of the dispatch at {site:#x} runs past the end of the section that holds it",
                    load.table
                ))
            })?;
            // The invariant: every non-null target an instruction boundary
            // of this function's code, inside its extent.
            let valid = |t: u64| extent.contains(t) && module.is_code_va(t) && unit.is_boundary(t);
            // A check that does not cover this bound read cleanly to its own
            // (a bad entry below it would cover): resume after it.
            let mut check = known.unwrap_or(Checked {
                entries: 0,
                first_target: None,
                first_bad: None,
            });
            let from = check.entries;
            registry.reserve(entries - from)?;
            check.entries = entries;
            for (i, chunk) in bytes
                .chunks_exact(width as usize)
                .enumerate()
                .skip(from as usize)
            {
                tick_entry(stride)?;
                registry.entries_read += 1;
                let t = decode_entry(module, load.entries, load.table, chunk);
                if t == 0 {
                    continue;
                }
                check.first_target.get_or_insert(i as u64);
                if !valid(t) {
                    check.first_bad = Some((i as u64, t));
                    break;
                }
            }
            registry.checked.insert(check_key, check);
            check
        }
    };
    // The outcome for this site's bound.
    let bad = check.first_bad.filter(|(b, _)| *b < entries);
    let held = bad.map_or(entries, |(b, _)| b);
    if bad.is_none() && check.first_target.is_none_or(|first| first >= entries) {
        return Err(SiteError::Outside(format!(
            "the table at {:#x} read by the dispatch at {site:#x} holds no target at all ({entries} null entries): not a jump table",
            load.table
        )));
    }
    if let Some((b, value)) = bad {
        let why = if extent.contains(value) {
            "not an instruction boundary of the function's decoded code"
        } else {
            "outside the function"
        };
        if guard.source.is_exact() || b == 0 {
            return Err(SiteError::Outside(format!(
                "the table at {:#x} read by the dispatch at {site:#x} names the target {value:#x} at entry {b}, which is {why} ({}): not a jump table by the one-function invariant",
                load.table,
                describe(&extent)
            )));
        }
        // A mask bounds the value, not the table: the table ends here.
        ended_by = TableEnd::NotATarget {
            at: load.table + width * b,
            value,
        };
    }
    // Charge what is held — the entries past a mask-bounded table's first
    // non-target are not (review N-5) — then take the targets past what the
    // registered table already holds, and only those: the entries before
    // `have` were decoded by an earlier site and are the same words.
    let mut charge = Charge {
        budget: registry.budget,
        table: false,
        slots: 0,
    };
    let targets: Option<Vec<u64>> = if held > have {
        registry.reserve(held - have)?;
        if existing.is_none() {
            registry.budget.table().map_err(SiteError::Fatal)?;
            charge.table = true;
        }
        let more = (held - have) as usize;
        // A refused charge is not held: the error refuses the image whole.
        registry.budget.slots(more).map_err(SiteError::Fatal)?;
        charge.slots = more;
        // `held` never exceeds the entries a check of this key read from
        // the same image bytes (a clean check read `entries` of them; a
        // bad entry is below what its check read), so this read cannot
        // fail. Were that ever broken it is refused by name — the charge
        // refunded — rather than held as an empty list.
        let bytes = module.bytes_at(load.table, (held * width) as usize).ok_or_else(|| {
            SiteError::PastSection(format!(
                "the jump table at {:#x} ({held} entries of {width} bytes) of the dispatch at {site:#x} could not be read for its targets after its check had read it: refused rather than held empty",
                load.table
            ))
        })?;
        let mut targets = Vec::with_capacity(more);
        for chunk in bytes[(have * width) as usize..].chunks_exact(width as usize) {
            tick_entry(stride)?;
            targets.push(decode_entry(module, load.entries, load.table, chunk));
        }
        registry.entries_read += targets.len() as u64;
        Some(targets)
    } else {
        None
    };
    charge.keep();
    let index = IndexRule {
        index_register: register_name(guard.register),
        index_width: guard.register.size() as u8,
        signed: guard.signed,
        bias: guard.bias,
        bound: guard.bound,
        bound_source: guard.source,
        dispatch_site: site,
        entry_width: load.entry_width,
        index_entry_width: index_table.map(|_| 1),
    };
    let jump_site = JumpSite {
        index,
        through_stub: stub.map(|(_, at)| at),
        base_inferred: load.base_inferred,
        function: Arc::unwrap_or_clone(extent),
    };
    match existing {
        Some(i) => {
            let table = &mut registry.tables[i];
            if let Some(targets) = targets {
                table.slots.extend(targets);
                table.ended_by = ended_by;
            }
            table.sites.push(jump_site);
        }
        None => {
            registry.by_key.insert(key, registry.tables.len());
            registry.tables.push(Building {
                va: load.table,
                kind,
                entry_width: load.entry_width,
                slots: targets.unwrap_or_default(),
                sites: vec![jump_site],
                ended_by,
                index_extent,
            });
        }
    }
    Ok(())
}

/// What reading a table against one extent found, kept so that the next
/// site of the same extent does not read it again.
#[derive(Clone, Copy)]
struct Checked {
    /// Entries read and checked.
    entries: u64,
    /// The first non-null entry, if one was read.
    first_target: Option<u64>,
    /// The first non-null entry that is not a target, and its value; the
    /// read stops there.
    first_bad: Option<(u64, u64)>,
}

impl Checked {
    /// Whether a site that reaches `entries` entries is answered by this
    /// check: it read that far, or stopped at a non-target before it.
    fn covers(&self, entries: u64) -> bool {
        self.entries >= entries || self.first_bad.is_some_and(|(b, _)| b < entries)
    }
}

/// Slots and a table charged for a site, returned to the budget when the
/// site is refused after the charge (so `spent` is what is held, and a
/// refused table costs only its transient read, at most
/// [`MAX_JUMP_TABLE_ENTRIES`] words).
struct Charge<'b> {
    budget: &'b TableBudget,
    table: bool,
    slots: usize,
}

impl Charge<'_> {
    fn keep(&mut self) {
        self.table = false;
        self.slots = 0;
    }
}

impl Drop for Charge<'_> {
    fn drop(&mut self) {
        if self.table {
            self.budget.refund_table();
        }
        if self.slots > 0 {
            self.budget.refund(self.slots);
        }
    }
}

/// The most ranges of a function's extent a diagnostic names one by one.
const RANGES_NAMED: usize = 8;

fn describe(extent: &FunctionExtent) -> String {
    match extent {
        // At most `RANGES_NAMED` ranges, then how many more and the span:
        // a function of a thousand chained fragments named each one in
        // every PE0060 of its dispatches, 16 KB a message and 1 MB for one
        // image (task FUZZ fix round 1, the pointer_tables target).
        FunctionExtent::Pdata { ranges } if ranges.len() > RANGES_NAMED => {
            let named = ranges[..RANGES_NAMED]
                .iter()
                .map(|(b, e)| format!("{b:#x}..{e:#x}"))
                .collect::<Vec<_>>()
                .join(", ");
            let low = ranges.iter().map(|r| r.0).min().unwrap_or(0);
            let high = ranges.iter().map(|r| r.1).max().unwrap_or(0);
            format!(
                "{named} and {} more of {} ranges, all within {low:#x}..{high:#x}",
                ranges.len() - RANGES_NAMED,
                ranges.len()
            )
        }
        FunctionExtent::Pdata { ranges } => ranges
            .iter()
            .map(|(b, e)| format!("{b:#x}..{e:#x}"))
            .collect::<Vec<_>>()
            .join(", "),
        FunctionExtent::Derived { range, begin, end } => format!(
            "{:#x}..{:#x}, a range .pdata does not vouch for, from {begin:?} to {end:?}",
            range.0, range.1
        ),
    }
}

/// Analyse every dispatch site of one unit and register its tables, `stride`
/// (the caller's decode stride, in bytes) ticked once per instruction
/// looked at and by every table entry checked or held ([`ENTRY_WEIGHT`]);
/// once it says the call is cancelled the answer is `Cancelled`, which
/// every caller propagates.
pub(crate) fn analyse(
    module: &Module<'_>,
    unit: &Unit,
    extents: &Extents<'_>,
    registry: &mut Registry<'_>,
    sink: &mut Sink,
    stride: &mut Stride<'_, '_>,
) -> Result<Counts, PointerTablesError> {
    let mut counts = Counts::default();
    let mut plans: Vec<Plan> = Vec::new();
    let pdata_extent = OnceCell::new();
    for (c, code) in unit.codes.iter().enumerate() {
        for at in 0..code.insns.len() {
            let site = &code.insns[at];
            // Weighed like the decode, by the instruction's length (fix
            // round 3, R2: one unit per instruction weighed the slice built
            // at every dispatch site a quarter of a decoded byte).
            if stride.tick_by(u32::from(site.len() as u8)) {
                return Err(PointerTablesError::Cancelled);
            }
            let stub = match site.flow_control() {
                FlowControl::IndirectBranch => None,
                FlowControl::UnconditionalBranch if is_near_branch(site) => {
                    match stub_register(module, site.near_branch_target()) {
                        Some(stub) => Some(stub),
                        None => continue,
                    }
                }
                _ => continue,
            };
            if stub.is_none()
                && site.op0_kind() == OpKind::Memory
                && site.memory_index() == Register::None
            {
                continue;
            }
            match plan_site(module, unit, c, at, stub, extents, &pdata_extent) {
                Ok(plan) => plans.push(plan),
                Err(error) => report(error, site.ip(), &mut counts, sink)?,
            }
        }
    }
    // The tables of this function, by address, for "stop at the next
    // table" — per extent, since a unit of leaf code holds several
    // functions.
    let mut starts: HashMap<Arc<FunctionExtent>, Vec<u64>> = HashMap::new();
    for plan in &plans {
        starts
            .entry(plan.extent.clone())
            .or_default()
            .push(plan.load.table);
    }
    for tables in starts.values_mut() {
        tables.sort_unstable();
        tables.dedup();
    }
    for plan in plans {
        let next = starts.get(&plan.extent).and_then(|tables| {
            let at = tables.partition_point(|&va| va <= plan.load.table);
            tables.get(at).copied()
        });
        let site = plan.site;
        if let Err(error) = finish_site(module, unit, plan, next, registry, stride) {
            report(error, site, &mut counts, sink)?;
        }
    }
    Ok(counts)
}

/// [`SiteError::NotHeld`] when a byte of the `len` bytes of the `what` at
/// `va` lies in a range the module's source does not hold.
fn not_held(
    module: &Module<'_>,
    va: u64,
    len: u64,
    what: &str,
    site: u64,
) -> Result<(), SiteError> {
    match module.hole_end(va, len) {
        None => Ok(()),
        Some(_) => Err(SiteError::NotHeld(format!(
            "the {what} at {va:#x} ({len} bytes) of the dispatch at {site:#x} lies over a range the module's source does not hold: not read, so neither held nor refused"
        ))),
    }
}

fn report(
    error: SiteError,
    site: u64,
    counts: &mut Counts,
    sink: &mut Sink,
) -> Result<(), PointerTablesError> {
    match error {
        SiteError::NotTable => counts.not_tables += 1,
        SiteError::Undecoded(why) => {
            counts.undecoded += 1;
            sink.note(
                diagnostics::INDIRECT_JUMP_NOT_DECODED,
                "indirect jump",
                format!("jump at {site:#x}"),
                format!(
                    "the indirect jump at {site:#x} reads an indexed table entry but did not decode to a table: {why}"
                ),
            );
        }
        SiteError::Ceiling(message) => sink.degraded(
            diagnostics::JUMP_TABLE_CEILING,
            "jump table ceiling",
            format!("jump at {site:#x}"),
            message,
        ),
        SiteError::PastSection(message) => sink.degraded(
            diagnostics::JUMP_TABLE_PAST_SECTION,
            "jump table past section",
            format!("jump at {site:#x}"),
            message,
        ),
        SiteError::NotHeld(message) => sink.degraded(
            diagnostics::MAPPED_PAGE_ABSENT,
            "jump table not held",
            format!("jump at {site:#x}"),
            message,
        ),
        SiteError::Outside(message) => {
            counts.refused += 1;
            sink.note(
                diagnostics::JUMP_TABLE_TARGET_OUTSIDE_FUNCTION,
                "target outside",
                format!("jump at {site:#x}"),
                message,
            );
        }
        // Counted by the registry, named once by the scan.
        SiteError::Unread => {}
        SiteError::Fatal(error) => return Err(error),
    }
    Ok(())
}
