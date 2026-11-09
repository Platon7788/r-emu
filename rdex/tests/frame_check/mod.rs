//! The frame-facts invariant, checked against an unwinder (task FACADE4).
//!
//! `rdex::facts::frame_facts` states, for a program counter in the body of a
//! function, which slot each saved register is restored from and how far
//! the stack pointer moves. This module turns that statement into a frame an
//! unwinder can be handed — the stack pointer in the body, every frame
//! register at the value the prologue gave it, a stack filled with a pattern
//! whose value at each 8-byte slot is the slot's address XOR [`PATTERN_KEY`]
//! — and compares what the unwinder restored, slot for slot, with what the
//! facts said.
//!
//! The pattern is not the slot's own address (fix round 1, review I2): with
//! `[x] == x` a stack pointer *loaded* from a slot and one *computed* as that
//! slot's address read the same, and a push of `rsp` hid behind it. With the
//! key, a value loaded from a slot is told apart from arithmetic.
//!
//! Shared by `frame_facts_test.rs` (fixtures), `frame_facts_host_oracle.rs`
//! (System32, against rdex's `virtual_unwind` and the host's
//! `RtlVirtualUnwind`) and the `frame_facts` fuzz oracle, so all three hold
//! the facts to one comparison.

#![allow(dead_code)]

use rdex::facts::{
    ContextPointers, FrameFacts, HandlerType, MemoryTrait, ThreadContext, UnwindCode, epilogue_at,
    virtual_unwind,
};

/// How many offsets past `SizeOfProlog` are tried for a body pc that is in
/// no epilogue before the function is put in the "could not compare" bucket.
pub const BODY_PC_TRIES: u32 = 16;

/// What the pattern XORs each slot's address with.
pub const PATTERN_KEY: u64 = 0x0F0F_5A5A_0000_0000;

/// The pattern's value at the aligned address `address`.
pub fn pattern_at(address: u64) -> u64 {
    address ^ PATTERN_KEY
}

/// What eight bytes at `address` read on the pattern, on the 8-byte grid or
/// off it: an `ALLOC_LARGE` of any byte count, or a `SAVE_NONVOL_FAR` of any
/// displacement, can put a slot between two pattern values, and the read
/// takes the end of one and the start of the next.
pub fn pattern_value(address: u64) -> u64 {
    let shift = (address % 8) * 8;
    let low = pattern_at(address - address % 8);
    if shift == 0 {
        return low;
    }
    low >> shift | pattern_at(address - address % 8 + 8) << (64 - shift)
}

/// The nonvolatile registers' starting values: recognisable, and not
/// pattern values, so a register the unwind did not restore is told apart
/// from one it restored from a slot.
pub fn sentinel(register: usize) -> u64 {
    0x5A5A_0000_0000_0000 | (register as u64) << 8 | 0x11
}

/// An XMM register's starting value.
pub fn xmm_sentinel(register: usize) -> u128 {
    (0xC3C3_0000_0000_0000_0000_0000_0000_0000u128) | register as u128
}

/// What one comparison found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// The unwinder restored every register the facts name from the slot
    /// they name, nothing else, and left `Rsp` and `Rip` where the frame
    /// says: the entry's plus eight and the return address, or what a
    /// machine frame holds.
    Agrees,
    /// The comparison could not be made, and why: no body pc outside an
    /// epilogue, a frame past the pattern stack, or an unwinder that refused
    /// the frame.
    CouldNotCompare(String),
    /// The facts and the unwinder disagree; the sentence says where.
    Disagrees(String),
}

/// The pattern stack a comparison builds its frame on: `[low, high)`, the
/// function entered at `entry` inside it.
#[derive(Debug, Clone, Copy)]
pub struct Stack {
    /// The first byte.
    pub low: u64,
    /// One past the last.
    pub high: u64,
    /// The stack pointer the function is entered with (for a machine frame,
    /// the stack pointer at its first instruction, the frame above it).
    pub entry: u64,
}

/// The frame a comparison hands an unwinder.
#[derive(Debug, Clone)]
pub struct Probe {
    /// The pc in the body.
    pub pc: u64,
    /// The stack pointer the function was entered with.
    pub entry_rsp: u64,
    /// The context at `pc`.
    pub context: ThreadContext,
}

/// A body pc of `facts`' entry that no epilogue covers, by the unwinder's
/// own matcher over `memory`: past `SizeOfProlog` and every prologue code's
/// `CodeOffset` (a version-2 `UWOP_EPILOG` slot's is an epilogue's size or
/// distance, not a prologue offset, and is left out — review M5).
pub fn body_pc(memory: &dyn MemoryTrait, base: u64, facts: &FrameFacts) -> Result<u64, String> {
    let function = &facts.resolved;
    let length = function.end.saturating_sub(function.begin);
    let info = &facts.chain[0].info;
    let start = info
        .codes
        .iter()
        .filter(|code| !matches!(code, UnwindCode::Epilog { .. }))
        .map(|code| code.offset())
        .chain([facts.size_of_prolog])
        .max()
        .unwrap_or(0);
    for extra in 0..BODY_PC_TRIES {
        let offset = u32::from(start) + extra;
        if offset >= length {
            break;
        }
        let pc = base + u64::from(function.begin) + u64::from(offset);
        match epilogue_at(memory, base, pc, function, info) {
            Ok(None) => return Ok(pc),
            Ok(Some(_)) => continue,
            Err(error) => return Err(format!("epilogue_at at {pc:#x}: {error:#}")),
        }
    }
    Err(format!(
        "no offset from SizeOfProlog {} to {} bytes past it, inside a {length}-byte function, is outside an epilogue",
        facts.size_of_prolog,
        BODY_PC_TRIES - 1
    ))
}

/// Every register a `UWOP_SET_FPREG` of the chain sets, with the value it
/// holds in the body, in bytes from the entry's stack pointer — this
/// module's own walk of the codes in execution order (the primary's first,
/// each info's last code first), not the door's. A fragment with no frame
/// register of its own still runs with the frame register its primary set
/// (review M1), so the probe gives it that value.
pub fn body_frame_registers(facts: &FrameFacts) -> Vec<(u8, i64)> {
    let mut rsp = 0i64;
    let mut set: Vec<(u8, i64)> = Vec::new();
    for link in facts.chain.iter().rev() {
        for code in link.info.codes.iter().rev() {
            match *code {
                UnwindCode::PushNonvol { .. } => rsp -= 8,
                UnwindCode::AllocLarge { size, .. } | UnwindCode::AllocSmall { size, .. } => {
                    rsp -= i64::from(size)
                }
                UnwindCode::SetFpreg { .. } => {
                    if let Some((register, offset)) = link.info.frame_register {
                        set.retain(|(r, _)| *r != register);
                        set.push((register, rsp + 16 * i64::from(offset)));
                    }
                }
                _ => {}
            }
        }
    }
    set
}

/// How far above the entry a machine frame's reads reach: its return
/// address and stack pointer slots, after an error code when there is one.
fn machine_frame_skip(facts: &FrameFacts) -> Option<u64> {
    facts
        .machine_frame
        .map(|frame| if frame.error_code { 8 } else { 0 })
}

/// The probe for `facts` with the function entered at `stack.entry`, or why
/// the frame cannot be built on the stack.
pub fn probe(
    memory: &dyn MemoryTrait,
    base: u64,
    facts: &FrameFacts,
    stack: &Stack,
) -> Result<Probe, String> {
    let entry_rsp = stack.entry;
    let below = (entry_rsp - stack.low) as i128;
    let above = (stack.high - entry_rsp) as i128;
    let frames = body_frame_registers(facts);
    let slots = facts
        .saved_integers
        .iter()
        .chain(&facts.saved_xmm)
        .map(|saved| i128::from(saved.slot))
        .chain(frames.iter().map(|(_, value)| i128::from(*value)))
        .chain([
            i128::from(facts.establisher_frame),
            -i128::from(facts.stack_allocation),
            facts.frame.map_or(0, |frame| i128::from(frame.value)),
            machine_frame_skip(facts).map_or(0, |skip| i128::from(skip) + 32),
        ]);
    let (lowest, highest) = slots.fold((0i128, 0i128), |(low, high), slot| {
        (low.min(slot), high.max(slot))
    });
    if lowest < -below + 64 || highest + 16 > above {
        return Err(format!(
            "the frame reaches from {lowest} to {highest} bytes around the entry's stack pointer, past the pattern stack's {below:#x} below and {above:#x} above it"
        ));
    }
    let pc = body_pc(memory, base, facts)?;
    let mut context = ThreadContext::new_x64(0x1234, 0);
    context.rip = pc;
    for (register, value) in context.gpr.iter_mut().enumerate() {
        *value = sentinel(register);
    }
    for (register, value) in context.xmm.iter_mut().enumerate() {
        *value = xmm_sentinel(register);
    }
    context.gpr[4] = entry_rsp - facts.stack_allocation;
    for (register, value) in &frames {
        context.gpr[usize::from(*register)] = entry_rsp.wrapping_add_signed(*value);
    }
    // The facts' own frame register last: it is the claim under test.
    if let Some(frame) = &facts.frame {
        context.gpr[usize::from(frame.register)] = entry_rsp.wrapping_add_signed(frame.value);
    }
    context.rflags = 0x202;
    context.mxcsr = 0x1f80;
    Ok(Probe {
        pc,
        entry_rsp,
        context,
    })
}

/// The integer registers `facts`' chain saves with `UWOP_SAVE_NONVOL_FAR`,
/// read from the `UNWIND_INFO` bytes: the reader folds that op into
/// `SaveNonvol`, and the form is what the host answers differently for.
pub fn far_integer_saves(memory: &dyn MemoryTrait, base: u64, facts: &FrameFacts) -> Vec<u8> {
    const UWOP_ALLOC_LARGE: u8 = 1;
    const UWOP_SAVE_NONVOL: u8 = 4;
    const UWOP_SAVE_NONVOL_FAR: u8 = 5;
    const UWOP_EPILOG: u8 = 6;
    const UWOP_SAVE_XMM128: u8 = 8;
    const UWOP_SAVE_XMM128_FAR: u8 = 9;
    let mut far = Vec::new();
    for link in &facts.chain {
        let info = base + u64::from(link.entry.unwind_info);
        let mut header = [0u8; 4];
        if memory.read(info, &mut header).is_err() {
            continue;
        }
        let count = usize::from(header[2]);
        let mut codes = vec![0u8; count * 2];
        if memory.read(info + 4, &mut codes).is_err() {
            continue;
        }
        let mut slot = 0;
        while slot < count {
            let (op, op_info) = (codes[slot * 2 + 1] & 0xf, codes[slot * 2 + 1] >> 4);
            if op == UWOP_SAVE_NONVOL_FAR {
                far.push(op_info);
            }
            slot += match op {
                UWOP_ALLOC_LARGE if op_info == 0 => 2,
                UWOP_ALLOC_LARGE | UWOP_SAVE_NONVOL_FAR | UWOP_SAVE_XMM128_FAR => 3,
                UWOP_SAVE_NONVOL | UWOP_EPILOG | UWOP_SAVE_XMM128 => 2,
                _ => 1,
            };
        }
    }
    far
}

/// The host's `restored_from` with the slot `facts` name written in for each
/// register of `far` the host left empty, and how many there were.
///
/// `RtlVirtualUnwind` restores a `UWOP_SAVE_NONVOL_FAR` register and writes
/// no `IntegerContext` pointer for it, though it writes one for every other
/// save, `UWOP_SAVE_XMM128_FAR` included (measured 2026-11-06 on `nvcpl.dll`
/// and on the fixture in `virtual_unwind_host_oracle.rs`). So the pointer
/// cannot say where such a register came from, and what [`compare`] then
/// judges it by is its value: the pattern read at the slot the facts name.
/// Only a register with a far save and no pointer is touched, so a near save
/// with no pointer stays a disagreement.
pub fn far_saves_by_value(
    facts: &FrameFacts,
    probe: &Probe,
    restored_from: &ContextPointers,
    far: &[u8],
) -> (ContextPointers, usize) {
    let mut pointers = restored_from.clone();
    let mut judged = 0;
    for register in far {
        let index = usize::from(*register);
        if pointers.integer[index].is_none()
            && let Some(slot) = facts.integer_slot(*register)
        {
            pointers.integer[index] = Some(probe.entry_rsp.wrapping_add_signed(slot));
            judged += 1;
        }
    }
    (pointers, judged)
}

/// Compare what an unwinder restored from `probe` with `facts`: the slot
/// each register came from (`restored_from`), the values (each slot's is
/// [`pattern_value`] there), `Rsp` and `Rip`.
pub fn compare(
    facts: &FrameFacts,
    probe: &Probe,
    restored_from: &ContextPointers,
    gpr: &[u64; 16],
    rip: u64,
) -> Verdict {
    let entry = probe.entry_rsp;
    for register in 0..16u8 {
        if register == 4 {
            continue;
        }
        let expected = facts
            .integer_slot(register)
            .map(|slot| entry.wrapping_add_signed(slot));
        let actual = restored_from.integer[usize::from(register)];
        if expected != actual {
            return Verdict::Disagrees(format!(
                "register {register}: the facts say {expected:#x?}, the unwinder restored it from {actual:#x?}"
            ));
        }
        if let Some(slot) = expected
            && gpr[usize::from(register)] != pattern_value(slot)
        {
            return Verdict::Disagrees(format!(
                "register {register}: restored from {slot:#x} but holds {:#x}, not the pattern's value there",
                gpr[usize::from(register)]
            ));
        }
        let xmm_expected = facts
            .xmm_slot(register)
            .map(|slot| entry.wrapping_add_signed(slot));
        let xmm_actual = restored_from.xmm[usize::from(register)];
        if xmm_expected != xmm_actual {
            return Verdict::Disagrees(format!(
                "xmm{register}: the facts say {xmm_expected:#x?}, the unwinder restored it from {xmm_actual:#x?}"
            ));
        }
    }
    // Without a machine frame the return address is at the entry's stack
    // pointer and the caller's is eight above; with one, both come out of
    // the frame (review I1): `Rip` at `entry + skip`, `Rsp` at
    // `entry + skip + 24`.
    let (expected_rsp, expected_rip) = match machine_frame_skip(facts) {
        None => (entry + 8, pattern_at(entry)),
        Some(skip) => (pattern_at(entry + skip + 24), pattern_at(entry + skip)),
    };
    if gpr[4] != expected_rsp {
        return Verdict::Disagrees(format!(
            "Rsp after the unwind is {:#x}, not {expected_rsp:#x}: the facts' allocation of {:#x} is not the frame's",
            gpr[4], facts.stack_allocation
        ));
    }
    if rip != expected_rip {
        return Verdict::Disagrees(format!(
            "Rip after the unwind is {rip:#x}, not {expected_rip:#x}, the pattern's value where the facts put the return address"
        ));
    }
    Verdict::Agrees
}

/// The internal comparison: rdex's own `virtual_unwind` over `memory`, which
/// must hold the image at `base` and the pattern over the stack.
pub fn against_virtual_unwind(
    memory: &dyn MemoryTrait,
    base: u64,
    facts: &FrameFacts,
    stack: &Stack,
) -> Verdict {
    let probe = match probe(memory, base, facts, stack) {
        Ok(probe) => probe,
        Err(why) => return Verdict::CouldNotCompare(why),
    };
    match virtual_unwind(
        memory,
        base,
        probe.pc,
        &facts.resolved,
        &probe.context,
        HandlerType::None,
    ) {
        Ok(unwound) => compare(
            facts,
            &probe,
            &unwound.restored_from,
            &unwound.context.gpr,
            unwound.context.rip,
        ),
        Err(error) => Verdict::CouldNotCompare(format!("virtual_unwind refused: {error:#}")),
    }
}

/// The pattern over `[low, low + size)`: every aligned 8-byte slot holds
/// [`pattern_at`] its address.
pub fn counting_pattern(low: u64, size: usize) -> Vec<u8> {
    let mut bytes = vec![0u8; size];
    for (index, chunk) in bytes.as_chunks_mut::<8>().0.iter_mut().enumerate() {
        *chunk = pattern_at(low + index as u64 * 8).to_le_bytes();
    }
    bytes
}
