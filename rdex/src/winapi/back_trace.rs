//! Which functions called a function.

use remu64::Result;
use remu64::memory::MemoryTrait;

use super::exceptions::{is_sentinel, is_sentinel_32};
use super::unwind::{Found, caller_rip_and_rsp_at, find_function_entry};
use super::world::Row;
use super::{ApiCall, ShimAbi, context, probe_work};
use crate::address_space::{RETURN_SENTINEL_32, RETURN_SENTINEL_64};
use crate::syscall::CallAbi;
use crate::unwind::{HandlerType, virtual_unwind_traced};

/// Where [`crate::thread_context::ThreadContext::gpr`] has `rsp`.
const RSP: usize = 4;

/// The place the caller is at, and those of the functions that called it: `wanted` at most.
fn callers(call: &mut ApiCall<'_>, wanted: usize) -> Result<Vec<u64>> {
    let mut found = Vec::new();
    let entry_rsp = call.entry_rsp;
    let (mut pc, rsp) = caller_rip_and_rsp_at(call.engine_ref(), entry_rsp)?;
    let mut own = context::capture(call.engine_ref())?;
    own.gpr[RSP] = rsp;
    while found.len() < wanted && !is_sentinel(pc) {
        // Work of about this many reads.
        probe_work::access(8)?;
        found.push(pc);
        let (engine, state) = call.split();
        let place = find_function_entry(engine, state, pc);
        pc = match place.map_err(|error| call.fail(error))? {
            Found::Nothing => {
                return Err(call.fail(format!(
                    "the code at {pc:#x} is in no module, so its caller is not known"
                )));
            }
            Found::Leaf { .. } => {
                let next = call.engine_ref().memory.read_u64(own.rsp())?;
                own.gpr[RSP] = own.rsp().wrapping_add(8);
                next
            }
            Found::Entry {
                image_base, entry, ..
            } => {
                let memory = &call.engine_ref().memory;
                let none = HandlerType::None;
                let traced = virtual_unwind_traced(memory, image_base, pc, &entry, &own, none);
                let traced = traced.map_err(|error| call.fail(format!("{error:#}")))?;
                if traced.volatile_read.is_some() {
                    return Err(call.fail(format!("the caller of {pc:#x} is not known")));
                }
                own = traced.unwound.context;
                own.rip
            }
        };
    }
    ended(call, found, wanted, pc, RETURN_SENTINEL_64)
}

/// As [`callers`], in a 32-bit program: by the frames `ebp` links.
fn callers_x86(call: &mut ApiCall<'_>, wanted: usize) -> Result<Vec<u64>> {
    let mut found = Vec::new();
    let engine = call.engine_ref();
    let mut pc = engine.memory.read_u32(call.entry_rsp)?.into();
    let mut frame = engine.try_reg_read(remu64::Register::EBP)?;
    while found.len() < wanted && !is_sentinel_32(pc) {
        // Work of about this many reads.
        probe_work::access(8)?;
        found.push(pc);
        let link = engine.memory.read_u32(frame);
        let (Ok(next), Ok(to)) = (link, engine.memory.read_u32(frame.wrapping_add(4))) else {
            return Ok(found);
        };
        if u64::from(next) <= frame && !is_sentinel_32(to.into()) {
            return Ok(found);
        }
        (pc, frame) = (to.into(), next.into());
    }
    ended(call, found, wanted, pc, RETURN_SENTINEL_32)
}

/// What was `found`, unless Windows would have found more.
fn ended(
    call: &ApiCall<'_>,
    found: Vec<u64>,
    wanted: usize,
    pc: u64,
    end: u64,
) -> Result<Vec<u64>> {
    if found.len() < wanted && pc != end {
        return Err(call.fail("the callers of a function that Windows called are not modelled"));
    }
    Ok(found)
}

/// `USHORT RtlCaptureStackBackTrace(ULONG skip, ULONG count, PVOID *to, PULONG sum)`.
fn capture(call: &mut ApiCall<'_>) -> Result<u64> {
    let (skip, count) = (call.arg_u32(0)? as usize, call.arg_u32(1)? as usize);
    let (to, sum_to) = (call.arg(2)?, call.arg(3)?);
    let wanted = skip.saturating_add(count).min(u16::MAX.into());
    let found = match call.abi {
        CallAbi::Stdcall32 => callers_x86(call, wanted)?,
        _ => callers(call, wanted)?,
    };
    let width = call.teb_layout().pointer_bytes();
    let mut sum = 0u32;
    let found = found.get(skip..).unwrap_or_default();
    for (at, pc) in (to..).step_by(width as usize).zip(found) {
        call.write_pointer(at, *pc)?;
        sum = sum.wrapping_add(*pc as u32);
    }
    if sum_to != 0 && !found.is_empty() {
        call.write_u32(sum_to, sum)?;
    }
    Ok(found.len() as u64)
}

pub(super) const HANDLERS: &[Row] = &[("RtlCaptureStackBackTrace", ShimAbi::stdcall(4), capture)];
