//! How a program starts COM, and what else a modern one asks at its start. No component
//! is there: the function that makes one ends the run by name.

use std::collections::BTreeMap;

use remu64::Result;

use super::disk::{self, Found};
use super::tree::Failure;
use super::{Row, text_at, world_of};
use crate::winapi::{ApiCall, ShimAbi, environment};

const ALREADY: u64 = 1;
const CHANGED_MODE: u64 = 0x8001_0106;
const FILE_NOT_FOUND: u32 = 2;
/// `COINIT_APARTMENTTHREADED`.
const SINGLE: u32 = 2;
/// `PRODUCT_PROFESSIONAL`.
const PROFESSIONAL: u32 = 0x30;

/// Each thread's kind, and how often it started COM and OLE.
#[derive(Clone, Default)]
pub(super) struct Apartments(BTreeMap<u64, (bool, u32, u32)>);

/// Start COM in this thread, for itself alone or not.
fn start(call: &mut ApiCall<'_>, single: bool) -> Result<u64> {
    let thread = environment::get_current_thread_id(call)?;
    let all = &mut world_of(call).apartments.0;
    let own = all.entry(thread).or_insert((single, 0, 0));
    if own.0 != single {
        return Ok(CHANGED_MODE);
    }
    own.1 += 1;
    Ok(if own.1 > 1 { ALREADY } else { 0 })
}

/// `void CoUninitialize(void)`, and `void RoUninitialize(void)`.
fn end(call: &mut ApiCall<'_>) -> Result<u64> {
    let thread = environment::get_current_thread_id(call)?;
    let all = &mut world_of(call).apartments.0;
    if let Some(own) = all.get_mut(&thread) {
        own.1 -= 1;
        if own.1 == 0 {
            all.remove(&thread);
        }
    }
    Ok(0)
}

/// `HRESULT OleInitialize(LPVOID)`: good the first time, whoever started COM.
fn start_ole(call: &mut ApiCall<'_>) -> Result<u64> {
    let started = start(call, true)?;
    if started == CHANGED_MODE {
        return Ok(started);
    }
    let thread = environment::get_current_thread_id(call)?;
    let own = world_of(call).apartments.0.get_mut(&thread);
    let ole = &mut own.expect("just started").2;
    *ole += 1;
    Ok(if *ole > 1 { ALREADY } else { 0 })
}

/// `void OleUninitialize(void)`.
fn end_ole(call: &mut ApiCall<'_>) -> Result<u64> {
    let thread = environment::get_current_thread_id(call)?;
    if let Some(own) = world_of(call).apartments.0.get_mut(&thread) {
        own.2 = own.2.saturating_sub(1);
    }
    end(call)
}

/// `BOOL GetCurrentActCtx(HANDLE *)`: the program's own, which is none.
fn current_context(call: &mut ApiCall<'_>) -> Result<u64> {
    let to = call.arg(0)?;
    world_of(call);
    call.write_pointer(to, 0)?;
    Ok(1)
}

/// `HANDLE CreateActCtx(PCACTCTX)`.
fn create_context(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    let at = call.arg(0)?;
    let source = call.read_pointer(at + 8)?;
    let path = text_at(call, source, wide)?;
    match disk::file_at(call, &path) {
        Ok(Found::Missing) => call.set_last_error(FILE_NOT_FOUND)?,
        Err(Failure::Code(code)) => call.set_last_error(code)?,
        Err(Failure::Stop(error)) => return Err(error),
        Ok(_) => return Err(call.fail("a manifest of its own is not modelled")),
    }
    Ok(u64::MAX)
}

/// `BOOL ActivateActCtx(HANDLE, ULONG_PTR *)`.
fn activate(call: &mut ApiCall<'_>) -> Result<u64> {
    let (context, to) = (call.arg(0)?, call.arg(1)?);
    world_of(call);
    if context != 0 {
        return Err(call.fail("a manifest of its own is not modelled"));
    }
    call.write_pointer(to, 1)?;
    Ok(1)
}

/// `BOOL DeactivateActCtx(DWORD, ULONG_PTR)`.
fn deactivate(call: &mut ApiCall<'_>) -> Result<u64> {
    world_of(call);
    Ok(1)
}

/// `BOOL GetProductInfo(DWORD, DWORD, DWORD, DWORD, PDWORD)`.
fn product(call: &mut ApiCall<'_>) -> Result<u64> {
    let (major, to) = (call.arg_u32(0)?, call.arg(4)?);
    world_of(call);
    if major < 6 {
        return Err(call.fail("the edition of an older Windows is not modelled"));
    }
    call.write_u32(to, PROFESSIONAL)?;
    Ok(1)
}

pub(super) const ROWS: &[Row] = &[
    ("CoInitialize", ShimAbi::stdcall(1), |call| {
        start(call, true)
    }),
    ("CoInitializeEx", ShimAbi::stdcall(2), |call| {
        let single = call.arg_u32(1)? & SINGLE != 0;
        start(call, single)
    }),
    ("CoUninitialize", ShimAbi::stdcall(0), end),
    ("OleInitialize", ShimAbi::stdcall(1), start_ole),
    ("OleUninitialize", ShimAbi::stdcall(0), end_ole),
    ("RoInitialize", ShimAbi::stdcall(1), |call| {
        let single = call.arg_u32(0)? == 0;
        start(call, single)
    }),
    ("RoUninitialize", ShimAbi::stdcall(0), end),
    ("GetCurrentActCtx", ShimAbi::stdcall(1), current_context),
    ("CreateActCtxA", ShimAbi::stdcall(1), |call| {
        create_context(call, false)
    }),
    ("CreateActCtxW", ShimAbi::stdcall(1), |call| {
        create_context(call, true)
    }),
    ("ActivateActCtx", ShimAbi::stdcall(2), activate),
    ("DeactivateActCtx", ShimAbi::stdcall(2), deactivate),
    ("GetProductInfo", ShimAbi::stdcall(5), product),
];
