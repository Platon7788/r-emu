//! What one thread does to another: its registers, its end.

use remu64::memory::MemoryTrait;
use remu64::{Register, Result};

use super::super::context::{self, GuestContext};
use super::super::object::{CreateOutcome, finish_create};
use super::super::virtual_memory;
use super::super::world::{Row, injection, world_of};
use super::super::{ApiCall, CURRENT_THREAD_HANDLE, ShimAbi};
use super::{ERROR_INVALID_HANDLE, exit};

const INVALID_PARAMETER: u32 = 87;
/// The set of debug registers, at both widths, and where a `CONTEXT` has them.
const DEBUG: u32 = 0x10;
const DEBUG_AT: (u64, u64) = (0x48, 0x04);

/// `HANDLE OpenThread(DWORD, BOOL, DWORD id)`.
fn open(call: &mut ApiCall<'_>) -> Result<u64> {
    let id = u64::from(call.arg_u32(2)?);
    match by_id(call, id)? {
        Some(Ok(handle)) => Ok(handle),
        Some(Err(made)) => finish_create(call, made),
        None => {
            call.set_last_error(INVALID_PARAMETER)?;
            Ok(0)
        }
    }
}

/// A new handle to the thread `id`, `None` when there is none, or why there is no room.
pub(super) fn by_id(
    call: &mut ApiCall<'_>,
    id: u64,
) -> Result<Option<std::result::Result<u64, CreateOutcome>>> {
    world_of(call);
    let all = &call.state().threads().expect("a world's").all;
    let known = all.iter().position(|thread| thread.id == id);
    let Some(n) = known else {
        if super::super::environment::get_current_thread_id(call)? == id {
            return Ok(Some(Ok(CURRENT_THREAD_HANDLE)));
        }
        return Ok(None);
    };
    let ended = all[n].exit.is_some();
    let made = call.state_mut().objects.create_event(true, ended, None);
    let CreateOutcome::Created(handle) = made else {
        return Ok(Some(Err(made)));
    };
    call.state_mut().objects.make_thread(handle, n);
    Ok(Some(Ok(handle)))
}

/// The number of the thread at argument 0; `None` is the one that asks.
pub(super) fn other(call: &mut ApiCall<'_>) -> Result<std::result::Result<Option<usize>, u32>> {
    let handle = call.arg_handle(0)?;
    world_of(call);
    if handle == CURRENT_THREAD_HANDLE {
        return Ok(Ok(None));
    }
    let Some(n) = call.state().objects.thread(handle) else {
        return Ok(Err(ERROR_INVALID_HANDLE));
    };
    let own = call.state().threads().expect("a world's").current;
    Ok(Ok((n != own).then_some(n)))
}

/// `BOOL TerminateThread(HANDLE, DWORD)`. The modules are not told.
fn terminate(call: &mut ApiCall<'_>) -> Result<u64> {
    let n = match other(call)? {
        Ok(Some(n)) => n,
        Ok(None) => return exit(call, 1),
        Err(code) => {
            call.set_last_error(code)?;
            return Ok(0);
        }
    };
    end(call, n, 1)
}

/// End thread `n`, another one, with the code at argument `code`.
pub(super) fn end(call: &mut ApiCall<'_>, n: usize, code: usize) -> Result<u64> {
    let code = call.arg_u32(code)?;
    let thread = &mut call.state_mut().threads_mut().expect("a world's").all[n];
    if thread.exit.is_some() {
        return Ok(1);
    }
    thread.exit = Some(code);
    (thread.start, thread.wait, thread.call) = (None, None, None);
    let (stack, teb) = (thread.stack, thread.teb);
    call.state_mut().objects.end_thread(n);
    let (engine, state) = call.split();
    if let Some((stack, _)) = stack {
        for at in [stack, teb] {
            virtual_memory::unmap(engine, state, at)?;
        }
    }
    Ok(1)
}

/// Let `body` see the engine with the registers of thread `n`.
fn with_registers<T>(
    call: &mut ApiCall<'_>,
    n: Option<usize>,
    body: impl FnOnce(&mut ApiCall<'_>) -> Result<T>,
) -> Result<T> {
    let Some(n) = n else {
        return body(call);
    };
    let thread = &call.state().threads().expect("a world's").all[n];
    if thread.start.is_some() || thread.exit.is_some() {
        return Err(call.fail("the registers of a thread that does not run are not modelled"));
    }
    let cpu = thread.cpu.clone();
    let own = std::mem::replace(&mut call.engine().cpu, cpu);
    let result = body(call);
    let cpu = std::mem::replace(&mut call.engine().cpu, own);
    call.state_mut().threads_mut().expect("a world's").all[n].cpu = cpu;
    result
}

/// `BOOL GetThreadContext(HANDLE, LPCONTEXT)`. Sets it did not ask for are written too.
pub(in crate::winapi) fn get(call: &mut ApiCall<'_>) -> Result<u64> {
    let (thread, at) = (call.arg_handle(0)?, call.arg(1)?);
    if injection::with_registers(call, thread, |call| show(call, at))?.is_some() {
        return Ok(1);
    }
    let n = match other(call)? {
        Ok(n) => n,
        Err(code) => {
            call.set_last_error(code)?;
            return Ok(0);
        }
    };
    with_registers(call, n, |call| show(call, at))?;
    Ok(1)
}

/// Write the engine's registers to the `CONTEXT` at `at`.
fn show(call: &mut ApiCall<'_>, at: u64) -> Result<()> {
    let x86 = call.teb_layout().pointer_bytes() == 4;
    let engine = call.engine();
    if x86 {
        let flags = engine.memory.read_u32(at + context::CONTEXT32_FLAGS)?;
        let registers = context::capture_x86(engine)?;
        context::write_full_x86(engine, at, &registers, flags)?;
        debug_registers(call, at + DEBUG_AT.1, flags, 4, false)
    } else {
        let flags = engine.memory.read_u32(at + context::CONTEXT_FLAGS)?;
        let registers = context::capture(engine)?;
        context::write_full(engine, at, &registers, flags)?;
        debug_registers(call, at + DEBUG_AT.0, flags, 8, false)
    }
}

/// The six debug registers of a `CONTEXT`: all are zero, and nothing else can be set.
fn debug_registers(
    call: &mut ApiCall<'_>,
    at: u64,
    flags: u32,
    width: u64,
    sets: bool,
) -> Result<()> {
    if flags & DEBUG == 0 {
        return Ok(());
    }
    for n in 0..6 {
        if !sets {
            call.write_pointer(at + n * width, 0)?;
        } else if n != 4 && call.read_pointer(at + n * width)? != 0 {
            return Err(call.fail("breakpoints in debug registers are not modelled"));
        }
    }
    Ok(())
}

/// `BOOL SetThreadContext(HANDLE, const CONTEXT *)`.
pub(in crate::winapi) fn set(call: &mut ApiCall<'_>) -> Result<u64> {
    world_of(call);
    let (thread, at) = (call.arg_handle(0)?, call.arg(1)?);
    let x86 = call.teb_layout().pointer_bytes() == 4;
    let memory = &call.engine_ref().memory;
    let (context, debug_at, width) = if x86 {
        (context::read_x86(memory, at)?, DEBUG_AT.1, 4)
    } else {
        (context::read(memory, at)?, DEBUG_AT.0, 8)
    };
    debug_registers(call, at + debug_at, context.flags, width, true)?;
    if context.flags & 0xFFFF & !DEBUG == 0 {
        return Ok(1);
    }
    if injection::with_registers(call, thread, |call| load(call, &context, x86))?.is_some() {
        return Ok(1);
    }
    let n = match other(call)? {
        Ok(n) => n,
        Err(code) => {
            call.set_last_error(code)?;
            return Ok(0);
        }
    };
    let waits = n.is_none_or(|n| {
        let thread = &call.state().threads().expect("a world's").all[n];
        thread.call.is_some() || thread.wait.is_some()
    });
    if waits {
        return Err(call.fail("new registers for a thread inside a function are not modelled"));
    }
    with_registers(call, n, |call| load(call, &context, x86))?;
    Ok(1)
}

fn load(call: &mut ApiCall<'_>, context: &GuestContext, x86: bool) -> Result<()> {
    let engine = call.engine();
    let before = engine.try_reg_read(Register::RAX)?;
    if x86 {
        return context::apply_x86(engine, context);
    }
    context::apply(engine, context)?;
    if context.flags & 2 == 0 {
        engine.try_reg_write(Register::RAX, before)?;
    }
    Ok(())
}

pub(in crate::winapi) const ROWS: &[Row] = &[
    ("OpenThread", ShimAbi::stdcall(3), open),
    ("TerminateThread", ShimAbi::stdcall(2), terminate),
    ("GetThreadContext", ShimAbi::stdcall(2), get),
    ("SetThreadContext", ShimAbi::stdcall(2), set),
];
