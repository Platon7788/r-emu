//! The frame-facts invariant, checked against an unwinder (task FACADE4).
//!
//! `rdex::facts::frame_facts` states, for a program counter in the body of a
//! function, which slot each saved register is restored from and how far
//! the stack pointer moves. This module turns that statement into a frame an
//! unwinder can be handed — the stack pointer in the body, the frame
//! register at the value the facts give it, a stack filled with a counting
//! pattern (every 8-byte slot holds its own address) — and compares what the
//! unwinder restored, slot for slot, with what the facts said.
//!
//! Shared by `frame_facts_test.rs` (fixtures), `frame_facts_host_oracle.rs`
//! (System32, against rdex's `virtual_unwind` and the host's
//! `RtlVirtualUnwind`) and the `frame_facts` fuzz oracle, so all three hold
//! the facts to one comparison.

#![allow(dead_code)]

use rdex::facts::{
    ContextPointers, FrameFacts, HandlerType, MemoryTrait, ThreadContext, epilogue_at,
    virtual_unwind,
};

/// How many offsets past `SizeOfProlog` are tried for a body pc that is in
/// no epilogue before the function is put in the "could not compare" bucket.
pub const BODY_PC_TRIES: u32 = 16;

/// The nonvolatile registers' starting values: recognisable, and not
/// addresses of the pattern stack, so a register the unwind did not restore
/// is told apart from one it restored from a slot.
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
    /// they name, nothing else, and left `Rsp` at the entry's plus eight.
    Agrees,
    /// The comparison could not be made, and why: no body pc outside an
    /// epilogue, a machine frame, an allocation past the pattern stack, or
    /// an unwinder that refused the frame.
    CouldNotCompare(String),
    /// The facts and the unwinder disagree; the sentence says where.
    Disagrees(String),
}

/// The counting-pattern stack a comparison builds its frame on: `[low,
/// high)`, the function entered at `entry` inside it.
#[derive(Debug, Clone, Copy)]
pub struct Stack {
    /// The first byte.
    pub low: u64,
    /// One past the last.
    pub high: u64,
    /// The stack pointer the function is entered with.
    pub entry: u64,
}

/// The frame a comparison hands an unwinder.
#[derive(Debug, Clone)]
pub struct Probe {
    /// The pc in the body.
    pub pc: u64,
    /// The stack pointer the function was entered with: the return
    /// address's slot.
    pub entry_rsp: u64,
    /// The context at `pc`.
    pub context: ThreadContext,
}

/// A body pc of `facts`' entry that no epilogue covers, by the unwinder's
/// own matcher over `memory`, at `SizeOfProlog` or a few bytes past it.
pub fn body_pc(memory: &dyn MemoryTrait, base: u64, facts: &FrameFacts) -> Result<u64, String> {
    let function = &facts.resolved;
    let length = function.end.saturating_sub(function.begin);
    let info = &facts.chain[0].info;
    // Past `SizeOfProlog` and past every code of the entry's own: the same
    // offset on every compiler's output, and the body by both rules.
    let start = info
        .codes
        .iter()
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

/// The probe for `facts` with the function entered at `entry_rsp`: `None`
/// with the reason when the frame cannot be built on `[stack_low,
/// stack_high)`.
pub fn probe(
    memory: &dyn MemoryTrait,
    base: u64,
    facts: &FrameFacts,
    stack: &Stack,
) -> Result<Probe, String> {
    let entry_rsp = stack.entry;
    if facts.machine_frame.is_some() {
        return Err(
            "a machine frame: the return address is the CPU's, not at the entry's stack pointer"
                .to_string(),
        );
    }
    let below = (entry_rsp - stack.low) as i128;
    let above = (stack.high - entry_rsp) as i128;
    let slots = facts
        .saved_integers
        .iter()
        .chain(&facts.saved_xmm)
        .map(|saved| i128::from(saved.slot))
        .chain([
            i128::from(facts.establisher_frame),
            -i128::from(facts.stack_allocation),
            facts.frame.map_or(0, |frame| i128::from(frame.value)),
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

/// Compare what an unwinder restored from `probe` with `facts`: the slot
/// each register came from (`restored_from`), the values (the counting
/// pattern makes a value its slot's address), `Rsp` and `Rip`.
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
        // The pattern makes an aligned slot's value its address; a slot off
        // the 8-byte grid (an `ALLOC_LARGE` of any byte count can put one
        // there) reads two halves of neighbours, so only where it is from
        // is compared.
        if let Some(slot) = expected
            && slot % 8 == 0
            && gpr[usize::from(register)] != slot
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
    if gpr[4] != entry + 8 {
        return Verdict::Disagrees(format!(
            "Rsp after the unwind is {:#x}, not the entry's {entry:#x} plus 8: the facts' allocation of {:#x} is not the frame's",
            gpr[4], facts.stack_allocation
        ));
    }
    if rip != entry {
        return Verdict::Disagrees(format!(
            "Rip after the unwind is {rip:#x}, not the pattern's value at the entry's stack pointer {entry:#x}"
        ));
    }
    Verdict::Agrees
}

/// The internal comparison: rdex's own `virtual_unwind` over `memory`, which
/// must hold the image at `base` and the counting pattern over the stack.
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

/// The counting pattern over `[low, low + size)`: every 8-byte slot holds its
/// own address.
pub fn counting_pattern(low: u64, size: usize) -> Vec<u8> {
    let mut bytes = vec![0u8; size];
    for (index, chunk) in bytes.as_chunks_mut::<8>().0.iter_mut().enumerate() {
        *chunk = (low + index as u64 * 8).to_le_bytes();
    }
    bytes
}
