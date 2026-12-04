//! What the thread pool does later: timers, and functions that wait for an object. Each has
//! a thread that waits for its time, and does it again when it has to.

use remu64::Result;

use super::super::clock::{EMULATED_EPOCH_FILETIME, TICKS_PER_MILLISECOND};
use super::super::object::INVALID_HANDLE_VALUE;
use super::super::virtual_memory;
use super::super::world::{Row, world_of};
use super::super::{ApiCall, ShimAbi, probe_work};
use super::{For, Wait, Woken, start, wait_for_work};

const IO_PENDING: u32 = 997;
const INFINITE: u32 = u32::MAX;
/// `WT_EXECUTEONLYONCE`.
const ONCE: u32 = 8;

#[derive(Clone)]
pub(super) struct Later {
    /// The memory the program knows it by: the function, its argument, how often it runs
    /// now, and whether a timer is set.
    pub entry: u64,
    pub start: (u64, [u64; 3]),
    pub on: For,
    /// How long to wait before it is done again.
    pub again: Option<u64>,
    /// The second argument says whether the time was over.
    pub says_why: bool,
}

impl Later {
    pub fn arguments(&self, woken: Option<Woken>) -> [u64; 3] {
        let mut arguments = self.start.1;
        if self.says_why {
            arguments[1] = u64::from(woken == Some(None));
        }
        arguments
    }
}

/// Memory for something the pool does.
fn entry(call: &mut ApiCall<'_>, function: u64, argument: u64) -> Result<u64> {
    let width = call.teb_layout().pointer_bytes();
    let (engine, state) = call.split();
    let Some(entry) = state.heap.allocate(engine, 4 * width, true)? else {
        return Ok(0);
    };
    world_of(call);
    call.write_pointer(entry, function)?;
    call.write_pointer(entry + width, argument)?;
    Ok(entry)
}

/// Do it after `ticks`, or when an object it waits for is signalled.
fn later(call: &mut ApiCall<'_>, later: Later, ticks: Option<u64>) -> Result<()> {
    let Some(n) = start(call, 0, later.start.0, later.start.1, later.entry)? else {
        return Err(call.fail("there is no room for its thread"));
    };
    let until = until(call.engine().cpu.tsc, ticks);
    let threads = call.state_mut().threads_mut().expect("it has some");
    threads.waits += 1;
    threads.all[n].wait = Some(Wait {
        on: later.on.clone(),
        until,
        order: threads.waits,
        keeps: None,
    });
    threads.all[n].later = Some(later);
    Ok(())
}

pub(super) fn until(now: u64, ticks: Option<u64>) -> u64 {
    ticks.map_or(u64::MAX, |ticks| now.saturating_add(ticks))
}

/// Do it no more. What runs now goes on.
fn forget(call: &mut ApiCall<'_>, entry: u64) -> Result<()> {
    let threads = call.state_mut().threads_mut().expect("it has some");
    let mut gone = Vec::new();
    for thread in &mut threads.all {
        let Some(later) = thread.later.as_mut().filter(|later| later.entry == entry) else {
            continue;
        };
        later.again = None;
        if thread.start.take().is_some() {
            thread.wait = None;
            thread.exit = Some(0);
            gone.extend(thread.stack.map(|(stack, _)| stack));
            gone.push(thread.teb);
        }
    }
    let (engine, state) = call.split();
    for at in gone {
        virtual_memory::unmap(engine, state, at)?;
    }
    Ok(())
}

/// `PTP_TIMER CreateThreadpoolTimer(PTP_TIMER_CALLBACK, PVOID, PTP_CALLBACK_ENVIRON)`.
fn create_timer(call: &mut ApiCall<'_>) -> Result<u64> {
    let (function, argument) = (call.arg(0)?, call.arg(1)?);
    entry(call, function, argument)
}

/// `void SetThreadpoolTimer(PTP_TIMER, PFILETIME due, DWORD period, DWORD window)`.
fn set_timer(call: &mut ApiCall<'_>) -> Result<u64> {
    let (timer, due, period) = (call.arg(0)?, call.arg(1)?, call.arg_u32(2)?);
    let width = call.teb_layout().pointer_bytes();
    let function = call.read_pointer(timer)?;
    let argument = call.read_pointer(timer + width)?;
    world_of(call);
    forget(call, timer)?;
    call.write_pointer(timer + 3 * width, u64::from(due != 0))?;
    if due == 0 {
        return Ok(0);
    }
    let mut bytes = [0; 8];
    probe_work::read(call.engine_ref(), due, &mut bytes)?;
    // Below zero it is from now on, and otherwise a date.
    let due = i64::from_le_bytes(bytes);
    let ticks = if due < 0 {
        due.unsigned_abs()
    } else {
        let at = (due as u64).saturating_sub(EMULATED_EPOCH_FILETIME);
        at.saturating_sub(call.engine().cpu.tsc)
    };
    let timer = Later {
        entry: timer,
        start: (function, [timer, argument, timer]),
        on: For::Time,
        again: (period != 0).then(|| u64::from(period) * TICKS_PER_MILLISECOND),
        says_why: false,
    };
    later(call, timer, Some(ticks))?;
    Ok(0)
}

/// `BOOL IsThreadpoolTimerSet(PTP_TIMER)`.
fn is_timer_set(call: &mut ApiCall<'_>) -> Result<u64> {
    let at = call.arg(0)? + 3 * call.teb_layout().pointer_bytes();
    world_of(call);
    call.read_pointer(at)
}

/// `void CloseThreadpoolTimer(PTP_TIMER)`.
fn close_timer(call: &mut ApiCall<'_>) -> Result<u64> {
    let timer = call.arg(0)?;
    world_of(call);
    forget(call, timer)?;
    Ok(0)
}

/// `BOOL CreateTimerQueueTimer(PHANDLE, HANDLE queue, WAITORTIMERCALLBACK, PVOID, DWORD
/// due, DWORD period, ULONG)`.
fn queue_timer(call: &mut ApiCall<'_>) -> Result<u64> {
    let (to, function, argument) = (call.arg(0)?, call.arg(2)?, call.arg(3)?);
    let (due, period, flags) = (call.arg_u32(4)?, call.arg_u32(5)?, call.arg_u32(6)?);
    let entry = entry(call, function, argument)?;
    call.write_pointer(to, entry)?;
    let ticks = |ms: u32| u64::from(ms) * TICKS_PER_MILLISECOND;
    let timer = Later {
        entry,
        start: (function, [argument, 1, 0]),
        on: For::Time,
        again: (period != 0 && flags & ONCE == 0).then(|| ticks(period)),
        says_why: false,
    };
    later(call, timer, Some(ticks(due)))?;
    Ok(1)
}

/// `BOOL RegisterWaitForSingleObject(PHANDLE, HANDLE, WAITORTIMERCALLBACK, PVOID, ULONG,
/// ULONG)`.
fn register_wait(call: &mut ApiCall<'_>) -> Result<u64> {
    let (to, object, function) = (call.arg(0)?, call.arg_handle(1)?, call.arg(2)?);
    let (argument, timeout, flags) = (call.arg(3)?, call.arg_u32(4)?, call.arg_u32(5)?);
    let entry = entry(call, function, argument)?;
    call.write_pointer(to, entry)?;
    let ticks = (timeout != INFINITE).then(|| u64::from(timeout) * TICKS_PER_MILLISECOND);
    let wait = Later {
        entry,
        start: (function, [argument, 0, 0]),
        on: For::Objects(vec![object], false),
        again: (flags & ONCE == 0).then_some(ticks.unwrap_or(u64::MAX)),
        says_why: true,
    };
    later(call, wait, ticks)?;
    Ok(1)
}

/// Do no more what argument `index` names; argument `event` says whether to wait for what
/// runs now.
fn remove(call: &mut ApiCall<'_>, index: usize, event: usize) -> Result<u64> {
    let (entry, event) = (call.arg(index)?, call.arg_handle(event)?);
    let at = entry + 2 * call.teb_layout().pointer_bytes();
    world_of(call);
    forget(call, entry)?;
    let runs = call.read_pointer(at)?;
    match event {
        INVALID_HANDLE_VALUE if runs == 0 => Ok(1),
        INVALID_HANDLE_VALUE => {
            call.woken();
            call.wait(For::Change(at, runs), u64::MAX, None)
        }
        0 if runs == 0 => Ok(1),
        0 => {
            call.set_last_error(IO_PENDING)?;
            Ok(0)
        }
        _ => Err(call.fail("an event for the end of a callback is not modelled")),
    }
}

/// `BOOL UnregisterWait(HANDLE)`.
fn unregister(call: &mut ApiCall<'_>) -> Result<u64> {
    let entry = call.arg(0)?;
    let at = entry + 2 * call.teb_layout().pointer_bytes();
    world_of(call);
    forget(call, entry)?;
    if call.read_pointer(at)? == 0 {
        return Ok(1);
    }
    call.set_last_error(IO_PENDING)?;
    Ok(0)
}

pub(in crate::winapi) const ROWS: &[Row] = &[
    ("CreateThreadpoolTimer", ShimAbi::stdcall(3), create_timer),
    ("SetThreadpoolTimer", ShimAbi::stdcall(4), set_timer),
    ("IsThreadpoolTimerSet", ShimAbi::stdcall(1), is_timer_set),
    (
        "WaitForThreadpoolTimerCallbacks",
        ShimAbi::stdcall(2),
        wait_for_work,
    ),
    ("CloseThreadpoolTimer", ShimAbi::stdcall(1), close_timer),
    ("CreateTimerQueueTimer", ShimAbi::stdcall(7), queue_timer),
    ("DeleteTimerQueueTimer", ShimAbi::stdcall(3), |call| {
        remove(call, 1, 2)
    }),
    (
        "RegisterWaitForSingleObject",
        ShimAbi::stdcall(6),
        register_wait,
    ),
    ("UnregisterWaitEx", ShimAbi::stdcall(2), |call| {
        remove(call, 0, 1)
    }),
    ("UnregisterWait", ShimAbi::stdcall(1), unregister),
];
