//! Threads of a program in a simulated world. They take turns on one processor: one
//! runs until it has to wait, or until its turn is over.
//!
//! A call that waits does not return. Its thread's next turn starts with the same
//! function, which learns from [`ApiCall::woken`] how the wait ended.

use std::collections::{BTreeSet, HashMap};
use std::num::NonZero;

use remu64::memory::MemoryTrait;
use remu64::{CpuState, EmulatorError, Register, Result, RunStop};

use super::exceptions::{GuestHooks, RunEnd, RunError};
use super::fls::FLS_MAXIMUM_AVAILABLE;
use super::object::{CreateOutcome, finish_create};
use super::world::{Row, injection, processes, world_of};
use super::{
    Answer, ApiCall, CURRENT_PROCESS_HANDLE, CURRENT_THREAD_HANDLE, GuestEngine, ShimAbi,
    WinEnvState,
};
use super::{WindowsEnvironment, clock, probe_work, teb, thread_data, virtual_memory};
use crate::address_space::{AddressSpaceLayout, SYNTHETIC_TEB_SIZE};
use crate::pe_image::TlsDirectory;

pub(super) mod control;
pub(super) mod itself;
pub(super) mod native;
pub(super) mod pool;

use pool::Later;

/// The instructions of one turn, and the time they take.
const TURN: usize = 100_000;
const TURN_TICKS: u64 = clock::TICKS_PER_MILLISECOND;
/// The time it takes to give up a turn.
const YIELD_TICKS: u64 = 100;

const STACK_SIZE: u64 = 0x10_0000;
const CREATE_SUSPENDED: u32 = 4;
const STILL_ACTIVE: u32 = 259;
const ERROR_INVALID_HANDLE: u32 = 6;

pub(super) const DLL_PROCESS_ATTACH: u64 = 1;
const DLL_THREAD_ATTACH: u64 = 2;
const DLL_THREAD_DETACH: u64 = 3;

/// A module's function: its address, the module's or a value, what it is, and whether
/// it is the module's start function.
pub(super) type Start = (u64, u64, String, bool);

/// What ends a wait.
#[derive(Debug, Clone)]
pub(super) enum For {
    /// Nothing but time.
    Time,
    /// One of the objects, or all.
    Objects(Vec<u64>, bool),
    /// The pointer at an address is not this any more.
    Change(u64, u64),
    /// A call that wakes who waits at an address.
    Wake(u64),
    /// A message for a thread, which comes first, or one of the objects.
    Input {
        handles: Vec<u64>,
        thread: u64,
        /// The `QS_` kinds of message.
        mask: u32,
        /// Whether a message counts that was there before, not only a new one.
        available: bool,
    },
}

/// How a wait ended: with a value, or because its time was over.
pub(super) type Woken = Option<u64>;

#[derive(Debug, Clone)]
struct Wait {
    on: For,
    until: u64,
    /// Who waits longest is first.
    order: u64,
    /// What the call is told instead.
    keeps: Option<Woken>,
}

#[derive(Clone)]
struct Thread {
    id: u64,
    teb: u64,
    /// Where its stack is. The first thread has the run's.
    stack: Option<(u64, u64)>,
    cpu: CpuState,
    slots: HashMap<u32, u64>,
    /// The function to start with, and its arguments.
    start: Option<(u64, [u64; 3])>,
    /// The function it started with; not known for the first.
    entry: Option<u64>,
    /// The thread pool's work it does.
    work: u64,
    /// What it does for the pool at some time.
    later: Option<Later>,
    suspended: u32,
    /// The modules know of it.
    told: bool,
    wait: Option<Wait>,
    woken: Option<Woken>,
    call: Option<Answer>,
    exit: Option<u32>,
}

impl Thread {
    fn end_wait(&mut self, how: Woken) {
        let wait = self.wait.take();
        self.woken = Some(wait.and_then(|wait| wait.keeps).unwrap_or(how));
    }
}

/// The threads of a program; none before it makes a second one.
#[derive(Clone, Default)]
pub(crate) struct Threads {
    all: Vec<Thread>,
    current: usize,
    waits: u64,
    /// The engine was stopped for the threads' sake.
    stopped: bool,
    /// What is left of the current turn, when a run stopped in it.
    left: Option<NonZero<usize>>,
    /// The code the current thread ends with.
    ending: Option<u32>,
    /// Whether the program itself runs, not what comes before and after it.
    pub open: bool,
    /// What the modules want called when a thread starts and ends.
    pub starts: Vec<Vec<Start>>,
    /// The libraries that do not.
    quiet: Vec<u64>,
    /// `None` in a captured process, whose modules' data is not known.
    pub data: Option<Vec<(u64, TlsDirectory)>>,
    /// The ids of the threads a debugger is not told of.
    hidden: BTreeSet<u64>,
}

impl Threads {
    /// Wake who waits at `address`: the first, or all.
    pub fn wake(&mut self, address: u64, every: bool) {
        let mut waiting = Vec::from_iter(self.all.iter_mut().filter(|thread| {
            let wait = thread.wait.as_ref();
            wait.is_some_and(|wait| matches!(wait.on, For::Wake(at) if at == address))
        }));
        waiting.sort_by_key(|thread| thread.wait.as_ref().map(|wait| wait.order));
        let count = if every { waiting.len() } else { 1 };
        for thread in waiting.into_iter().take(count) {
            thread.end_wait(Some(0));
        }
    }

    fn others(&self) -> bool {
        let mut all = self.all.iter().enumerate();
        all.any(|(n, thread)| n != self.current && thread.exit.is_none())
    }

    /// The current thread's stack, unless it is the run's.
    pub fn stack(&self) -> Option<(u64, u64)> {
        self.all.get(self.current)?.stack
    }
}

/// For runs that start in the state of another.
#[cfg(feature = "emulate")]
impl Threads {
    /// The current thread's thread block.
    pub fn block(&self) -> Option<u64> {
        Some(self.all.get(self.current)?.teb)
    }

    /// The calls that wait are not in the next run's list.
    pub fn forget_calls(&mut self) {
        for call in self
            .all
            .iter_mut()
            .filter_map(|thread| thread.call.as_mut())
        {
            call.index = None;
        }
    }

    /// Whether the run's own thread is the current one.
    pub fn in_first(&self) -> bool {
        self.current == 0
    }
}

impl WinEnvState {
    pub(super) fn threads(&self) -> Option<&Threads> {
        Some(&self.run_records.world.as_ref()?.threads)
    }

    pub(super) fn threads_mut(&mut self) -> Option<&mut Threads> {
        Some(&mut self.run_records.world.as_mut()?.threads)
    }

    /// The current thread's stack.
    pub(super) fn stack(&self, run: &AddressSpaceLayout) -> (u64, u64) {
        let own = self.threads().and_then(Threads::stack);
        own.unwrap_or_else(|| (run.stack().base, run.stack().end()))
    }

    /// Every thread's value in an FLS slot, which are gone from it.
    pub(super) fn take_slot(&mut self, index: u32) -> Vec<u64> {
        let own = self.fls.get(index);
        self.fls.set(index, 0);
        let mut values = vec![own];
        if let Some(threads) = self.threads_mut() {
            let current = threads.current;
            let all = threads.all.iter_mut().enumerate();
            let others = all.filter_map(|(n, thread)| {
                let value = thread.slots.remove(&index).unwrap_or_default();
                (n != current).then_some((n, value))
            });
            let others = Vec::from_iter(others);
            let before = others.iter().filter(|(n, _)| *n < current).count();
            values = others.into_iter().map(|(_, value)| value).collect();
            values.insert(before, own);
        }
        values.retain(|value| *value != 0);
        values
    }

    /// The thread blocks of every thread.
    pub(super) fn blocks(&self) -> Vec<u64> {
        let threads = self.threads().into_iter().flat_map(|threads| &threads.all);
        let alive = threads.filter(|thread| thread.exit.is_none());
        let mut blocks = Vec::from_iter(alive.map(|thread| thread.teb));
        if blocks.is_empty() {
            blocks.push(self.teb);
        }
        blocks
    }

    /// Whether the call that was just made waits.
    pub(super) fn waits(&self) -> bool {
        let current = self.threads().and_then(|t| t.all.get(t.current));
        current.is_some_and(|thread| thread.wait.is_some())
    }

    pub(super) fn keep_call(&mut self, call: Answer) {
        let threads = self.threads_mut().expect("one waits");
        threads.all[threads.current].call = Some(call);
    }

    /// End the waits that can end, the longest first.
    pub(super) fn settle(&mut self, engine: &GuestEngine) {
        let Some(world) = &mut self.run_records.world else {
            return;
        };
        let now = engine.cpu.tsc;
        let inputs = world
            .threads
            .all
            .iter()
            .map(|thread| match thread.wait.as_ref() {
                Some(Wait {
                    on:
                        For::Input {
                            thread,
                            mask,
                            available,
                            ..
                        },
                    ..
                }) => world.has_input(*thread, now, *mask, *available),
                _ => false,
            });
        let inputs = Vec::from_iter(inputs);
        let all = &mut world.threads.all;
        let waiting = all.iter().zip(0..);
        let waiting = waiting.filter_map(|(thread, n)| Some((thread.wait.as_ref()?.order, n)));
        let mut waiting = Vec::from_iter(waiting);
        waiting.sort_unstable();
        for (_, n) in waiting {
            let wait = all[n].wait.as_ref().expect("it waits");
            let end = match &wait.on {
                For::Objects(handles, every) => self.objects.take(handles, *every, n, now),
                For::Change(at, value) => {
                    let found = teb::read_pointer(engine, &self.teb_layout, *at);
                    (found.ok() != Some(*value)).then_some(0)
                }
                For::Input { handles, .. } if inputs[n] => Some(handles.len() as u64),
                For::Input { handles, .. } => self.objects.take(handles, false, n, now),
                For::Time | For::Wake(_) => None,
            };
            if end.is_some() || wait.until <= now {
                all[n].end_wait(end);
            }
        }
    }
}

impl ApiCall<'_> {
    /// How the wait this call was in ended; `None` when it was in none.
    pub(super) fn woken(&mut self) -> Option<Woken> {
        let threads = self.state.threads_mut()?;
        let current = threads.current;
        threads.all.get_mut(current)?.woken.take()
    }

    /// Whether other threads run while this one waits.
    pub(super) fn has_company(&self) -> bool {
        self.state.threads().is_some_and(Threads::others)
    }

    /// Wait, and let the others run. The call is asked again after it; what it returns
    /// now is not used.
    pub(super) fn wait(&mut self, on: For, until: u64, keeps: Option<Woken>) -> Result<u64> {
        if !self.state.exceptions.is_outermost() {
            return Err(self.fail(
                "a wait for another thread, in a function that was called back, is not modelled",
            ));
        }
        let threads = self.state.threads_mut().expect("it has company");
        threads.waits += 1;
        threads.stopped = true;
        let order = threads.waits;
        let current = threads.current;
        threads.all[current].wait = Some(Wait {
            on,
            until,
            order,
            keeps,
        });
        self.engine.emu_stop();
        Ok(0)
    }

    /// Wait until a time that takes `ticks` from now. `true` when it is over.
    pub(super) fn pause(&mut self, ticks: u64) -> Result<bool> {
        if self.woken().is_some() {
            return Ok(true);
        }
        if !self.has_company() || !self.state.exceptions.is_outermost() {
            return Ok(false);
        }
        let until = self.engine.cpu.tsc.saturating_add(ticks.max(YIELD_TICKS));
        self.wait(For::Time, until, None)?;
        if ticks == 0 {
            // It only lets the others go first.
            self.engine.cpu.tsc = until;
        }
        Ok(true)
    }

    /// Wake who waits at `address`: the first, or all.
    pub(super) fn wake(&mut self, address: u64, every: bool) {
        if let Some(threads) = self.state.threads_mut() {
            threads.wake(address, every);
        }
    }

    /// Whether `id` is a thread of the program that has not ended.
    pub(super) fn is_thread(&self, id: u64) -> bool {
        let threads = self.state.threads();
        let mut all = threads.into_iter().flat_map(|threads| &threads.all);
        all.any(|thread| thread.id == id && thread.exit.is_none())
    }

    fn thread(&mut self, handle: u64) -> Option<&mut Thread> {
        let known = self.state.objects.thread(handle);
        let threads = self.state.threads_mut()?;
        let own = (handle == CURRENT_THREAD_HANDLE).then_some(threads.current);
        threads.all.get_mut(known.or(own)?)
    }

    /// The id of the thread behind `handle`, and the code it ended with or has.
    pub(super) fn thread_facts(&mut self, handle: u64) -> Option<(u64, u32)> {
        let thread = self.thread(handle)?;
        Some((thread.id, thread.exit.unwrap_or(STILL_ACTIVE)))
    }
}

/// Make a thread that starts with `function`, and say which number it has. `None` when
/// there is no room; the last error says why.
fn start(
    call: &mut ApiCall<'_>,
    size: u64,
    function: u64,
    args: [u64; 3],
    work: u64,
) -> Result<Option<usize>> {
    let Some(data) = world_of(call).threads.data.clone() else {
        return Err(call.fail("a new thread in a captured process is not modelled"));
    };
    let layout = call.teb_layout();
    let first = call.teb();
    let mut cpu = call.engine().cpu.clone();
    let peb = call.read_pointer(layout.peb(first))?;
    let process = call.read_pointer(layout.client_id_process(first))?;
    let id = call.read_pointer(layout.client_id_thread(first))?;
    let threads = call.state_mut().threads_mut().expect("a world's");
    if threads.all.is_empty() {
        threads.all.push(Thread {
            id,
            teb: first,
            stack: None,
            cpu: cpu.clone(),
            slots: HashMap::new(),
            start: None,
            entry: None,
            work: 0,
            later: None,
            suspended: 0,
            told: true,
            wait: None,
            woken: None,
            call: None,
            exit: None,
        });
    }
    let id = threads.all.last().expect("one is there").id + 4;
    let n = threads.all.len();

    let size = size.max(STACK_SIZE).next_multiple_of(0x1_0000);
    let stack = virtual_memory::map_private(call, size)?;
    let teb = virtual_memory::map_private(call, SYNTHETIC_TEB_SIZE)?;
    if stack == 0 || teb == 0 {
        return Ok(None);
    }
    let width = layout.pointer_bytes();
    let top = stack + size;
    for (at, value) in [
        (layout.self_pointer(teb), teb),
        (layout.client_id_process(teb), process),
        (layout.client_id_thread(teb), id),
        (layout.peb(teb), peb),
        (layout.stack_base(teb), top),
        (layout.stack_limit(teb), stack),
    ] {
        call.write_pointer(at, value)?;
    }
    if width == 4 {
        // Nothing handles its exceptions yet.
        call.write_pointer(teb, u64::from(u32::MAX))?;
        cpu.segments.fs.base = teb;
    } else {
        cpu.segments.gs.base = teb;
    }
    let (engine, state) = call.split();
    thread_data::install(engine, state, teb, 0, &data)?;

    let new = CpuState::new();
    cpu.regs = new.regs;
    cpu.ymm_regs = new.ymm_regs;
    cpu.k_regs = new.k_regs;
    cpu.mxcsr = new.mxcsr;
    cpu.rflags = new.rflags;
    cpu.fpu = new.fpu;
    // As Windows starts every thread.
    cpu.fpu.control_word = 0x27f;
    let threads = state.threads_mut().expect("a world's");
    threads.all.push(Thread {
        id,
        teb,
        stack: Some((stack, top)),
        cpu,
        slots: HashMap::new(),
        start: Some((function, args)),
        entry: Some(function),
        work,
        later: None,
        suspended: 0,
        told: false,
        wait: None,
        woken: None,
        call: None,
        exit: None,
    });
    if threads.open && state.exceptions.is_outermost() {
        // From now on there are turns.
        state.threads_mut().expect("a world's").stopped = true;
        engine.emu_stop();
    }
    Ok(Some(n))
}

/// `HANDLE CreateThread(LPSECURITY_ATTRIBUTES, SIZE_T stack, LPTHREAD_START_ROUTINE,
/// LPVOID, DWORD flags, LPDWORD id)`.
fn create(call: &mut ApiCall<'_>) -> Result<u64> {
    create_from(call, 1)
}

/// `HANDLE CreateRemoteThread(HANDLE, …)`, and `CreateRemoteThreadEx`, which has a list of
/// attributes before the last argument.
fn create_remote(call: &mut ApiCall<'_>, extended: bool) -> Result<u64> {
    let process = call.arg_handle(0)?;
    if extended && call.arg(6)? != 0 {
        return Err(call.fail("a thread's attributes are not modelled"));
    }
    if let Some(n) = processes::process_of(call, process) {
        let (entry, id_at) = (
            (call.arg(3)?, call.arg(4)?),
            call.arg(6 + usize::from(extended))?,
        );
        let flags = call.arg_u32(5)?;
        let handle = injection::start(call, n, entry, flags)?;
        if id_at != 0 {
            let (id, _) = processes::facts(call, handle, true).expect("just made");
            call.write_u32(id_at, id as u32)?;
        }
        return Ok(handle);
    }
    if process != CURRENT_PROCESS_HANDLE || extended {
        return Err(call.fail("another process is not modelled"));
    }
    create_from(call, 2)
}

/// Start a thread; its stack's size is argument `first`.
fn create_from(call: &mut ApiCall<'_>, first: usize) -> Result<u64> {
    let (size, function) = (call.arg(first)?, call.arg(first + 1)?);
    let (argument, flags) = (call.arg(first + 2)?, call.arg_u32(first + 3)?);
    let id_at = call.arg(first + 4)?;
    let suspended = flags & CREATE_SUSPENDED != 0;
    let (handle, id) = begin(call, size, (function, argument), suspended)?;
    if handle != 0 && id_at != 0 {
        probe_work::write(call.engine(), id_at, &id.to_le_bytes())?;
    }
    Ok(handle)
}

/// Start a thread at a function with an argument: its handle and its id, or 0.
pub(super) fn begin(
    call: &mut ApiCall<'_>,
    size: u64,
    (function, argument): (u64, u64),
    suspended: bool,
) -> Result<(u64, u32)> {
    let made = call.state_mut().objects.create_event(true, false, None);
    let CreateOutcome::Created(handle) = made else {
        return Ok((finish_create(call, made)?, 0));
    };
    let Some(n) = start(call, size, function, [argument, 0, 0], 0)? else {
        call.state_mut().objects.close(handle);
        return Ok((0, 0));
    };
    call.state_mut().objects.make_thread(handle, n);
    let threads = call.state_mut().threads_mut().expect("it has some");
    let thread = &mut threads.all[n];
    thread.suspended = suspended.into();
    Ok((handle, thread.id as u32))
}

/// `BOOL QueueUserWorkItem(LPTHREAD_START_ROUTINE, PVOID, ULONG)`. The thread pool has a
/// thread for everything it does.
fn queue(call: &mut ApiCall<'_>) -> Result<u64> {
    let (function, argument) = (call.arg(0)?, call.arg(1)?);
    Ok(start(call, 0, function, [argument, 0, 0], 0)?
        .is_some()
        .into())
}

/// `BOOL TrySubmitThreadpoolCallback(PTP_SIMPLE_CALLBACK, PVOID, PTP_CALLBACK_ENVIRON)`.
fn submit_callback(call: &mut ApiCall<'_>) -> Result<u64> {
    let (function, argument) = (call.arg(0)?, call.arg(1)?);
    Ok(start(call, 0, function, [0, argument, 0], 0)?
        .is_some()
        .into())
}

/// `PTP_WORK CreateThreadpoolWork(PTP_WORK_CALLBACK, PVOID, PTP_CALLBACK_ENVIRON)`. It
/// has the two, and how often it was submitted and is not done.
fn create_work(call: &mut ApiCall<'_>) -> Result<u64> {
    let (function, argument) = (call.arg(0)?, call.arg(1)?);
    let width = call.teb_layout().pointer_bytes();
    let (engine, state) = call.split();
    let Some(work) = state.heap.allocate(engine, 3 * width, true)? else {
        return Ok(0);
    };
    world_of(call);
    call.write_pointer(work, function)?;
    call.write_pointer(work + width, argument)?;
    Ok(work)
}

/// `void SubmitThreadpoolWork(PTP_WORK)`.
fn submit_work(call: &mut ApiCall<'_>) -> Result<u64> {
    let work = call.arg(0)?;
    let width = call.teb_layout().pointer_bytes();
    let (function, argument) = (call.read_pointer(work)?, call.read_pointer(work + width)?);
    let open = call.read_pointer(work + 2 * width)?;
    call.write_pointer(work + 2 * width, open + 1)?;
    // The first argument says which callback this is.
    if start(call, 0, function, [work, argument, work], work)?.is_none() {
        return Err(call.fail("there is no room for its thread"));
    }
    Ok(0)
}

/// `void WaitForThreadpoolWorkCallbacks(PTP_WORK, BOOL cancel)`.
fn wait_for_work(call: &mut ApiCall<'_>) -> Result<u64> {
    let at = call.arg(0)? + 2 * call.teb_layout().pointer_bytes();
    let open = call.read_pointer(at)?;
    if call.woken().is_none() {
        world_of(call);
    }
    if open == 0 {
        return Ok(0);
    }
    call.wait(For::Change(at, open), u64::MAX, None)
}

/// `void CloseThreadpoolWork(PTP_WORK)`: what it still has to do is done. And `void
/// FreeLibraryWhenCallbackReturns(PTP_CALLBACK_INSTANCE, HMODULE)`: no library goes.
fn nothing(call: &mut ApiCall<'_>) -> Result<u64> {
    world_of(call);
    Ok(0)
}

pub(super) fn exit(call: &mut ApiCall<'_>, code: usize) -> Result<u64> {
    let code = call.arg_u32(code)?;
    if !call.state().exceptions.is_outermost() {
        return Err(call.fail("a thread that ends in a function that was called back"));
    }
    let threads = &mut world_of(call).threads;
    if !threads.open {
        return Err(call.fail("a thread that ends before the program starts"));
    }
    threads.ending = Some(code);
    call.engine().emu_stop();
    Ok(0)
}

/// `DWORD ResumeThread(HANDLE)` and `DWORD SuspendThread(HANDLE)`.
pub(super) fn suspend(call: &mut ApiCall<'_>, more: bool) -> Result<u64> {
    if let Some(woken) = call.woken() {
        return Ok(woken.unwrap_or_default());
    }
    world_of(call);
    let handle = call.arg_handle(0)?;
    if let Some(before) = processes::suspend(call, handle, more) {
        return Ok(before.into());
    }
    let Some(thread) = call.thread(handle) else {
        call.set_last_error(ERROR_INVALID_HANDLE)?;
        return Ok(u64::from(u32::MAX));
    };
    let before = u64::from(thread.suspended);
    thread.suspended = match more {
        true => thread.suspended + 1,
        false => thread.suspended.saturating_sub(1),
    };
    let own = thread.id;
    let threads = call.state().threads().expect("it has one");
    if more && threads.all[threads.current].id == own {
        return call.wait(For::Time, 0, Some(Some(before)));
    }
    Ok(before)
}

/// `BOOL SwitchToThread(void)`.
pub(super) fn switch(call: &mut ApiCall<'_>) -> Result<u64> {
    if call.woken().is_some() {
        return Ok(1);
    }
    world_of(call);
    Ok(call.pause(0)?.into())
}

/// `BOOL DisableThreadLibraryCalls(HMODULE)`.
fn be_quiet(call: &mut ApiCall<'_>) -> Result<u64> {
    let module = call.arg(0)?;
    world_of(call).threads.quiet.push(module);
    Ok(1)
}

pub(super) const ROWS: &[Row] = &[
    ("CreateThread", ShimAbi::stdcall(6), create),
    ("CreateRemoteThread", ShimAbi::stdcall(7), |call| {
        create_remote(call, false)
    }),
    ("CreateRemoteThreadEx", ShimAbi::stdcall(8), |call| {
        create_remote(call, true)
    }),
    ("ExitThread", ShimAbi::stdcall(1), |call| exit(call, 0)),
    ("FreeLibraryAndExitThread", ShimAbi::stdcall(2), |call| {
        exit(call, 1)
    }),
    ("ResumeThread", ShimAbi::stdcall(1), |call| {
        suspend(call, false)
    }),
    ("SuspendThread", ShimAbi::stdcall(1), |call| {
        suspend(call, true)
    }),
    ("QueueUserWorkItem", ShimAbi::stdcall(3), queue),
    (
        "TrySubmitThreadpoolCallback",
        ShimAbi::stdcall(3),
        submit_callback,
    ),
    ("CreateThreadpoolWork", ShimAbi::stdcall(3), create_work),
    ("SubmitThreadpoolWork", ShimAbi::stdcall(1), submit_work),
    (
        "WaitForThreadpoolWorkCallbacks",
        ShimAbi::stdcall(2),
        wait_for_work,
    ),
    ("CloseThreadpoolWork", ShimAbi::stdcall(1), nothing),
    (
        "FreeLibraryWhenCallbackReturns",
        ShimAbi::stdcall(2),
        nothing,
    ),
    ("SwitchToThread", ShimAbi::stdcall(0), switch),
    ("DisableThreadLibraryCalls", ShimAbi::stdcall(1), be_quiet),
];

/// What a run does after it stopped.
pub(super) enum Turn {
    /// Nothing that has to do with threads.
    Own,
    /// It goes on here.
    At(u64),
    Ended(RunEnd),
}

type RunResult<T> = std::result::Result<T, RunError>;

impl WindowsEnvironment {
    /// How many instructions the run may take at once; 0 is any number.
    pub(super) fn turn_length(&mut self) -> usize {
        let outermost = self.state.exceptions.is_outermost();
        match self.state.threads_mut() {
            Some(threads) if outermost && threads.others() => {
                threads.left.take().map_or(TURN, NonZero::get)
            }
            _ => 0,
        }
    }

    /// How many instructions the run has taken.
    pub(super) fn steps(&self) -> u64 {
        let work = self.state.run_records.work.as_ref();
        work.map_or(0, |work| work.step.get())
    }

    /// The run stopped in a turn of `count` that began at step `began`: a run that goes
    /// on with it has the rest.
    pub(super) fn keep_turn(&mut self, count: usize, began: u64) {
        let left = count.saturating_sub((self.steps() - began) as usize);
        if let Some(threads) = self.state.threads_mut() {
            threads.left = NonZero::new(left);
        }
    }

    /// A run stopped: whose turn is it?
    pub(super) fn next_turn(
        &mut self,
        engine: &mut GuestEngine,
        rest: &mut GuestHooks<'_>,
        until: u64,
        stop: RunStop,
    ) -> RunResult<Turn> {
        let outermost = self.state.exceptions.is_outermost();
        let Some(threads) = self.state.threads_mut().filter(|t| t.open && outermost) else {
            return Ok(Turn::Own);
        };
        let ending = threads.ending.take();
        let stopped = std::mem::take(&mut threads.stopped);
        match stop {
            RunStop::Until if threads.current != 0 => {
                let code = engine.reg_read(Register::EAX) as u32;
                return self.end_thread(engine, rest, until, code);
            }
            RunStop::Stopped if let Some(code) = ending => {
                return self.end_thread(engine, rest, until, code);
            }
            RunStop::Stopped if stopped => {
                if threads.all[threads.current].wait.is_none() {
                    return Ok(Turn::At(engine.reg_read(Register::RIP)));
                }
            }
            RunStop::InstructionLimit => engine.cpu.tsc += TURN_TICKS,
            _ => return Ok(Turn::Own),
        }
        self.leave(engine);
        self.enter_next(engine, rest, until)
    }

    /// Keep what the current thread has.
    fn leave(&mut self, engine: &GuestEngine) {
        let slots = self.state.fls.take_values();
        let threads = self.state.threads_mut().expect("it has some");
        let current = &mut threads.all[threads.current];
        current.cpu = engine.cpu.clone();
        current.slots = slots;
    }

    /// Go on with the next thread that can.
    fn enter_next(
        &mut self,
        engine: &mut GuestEngine,
        rest: &mut GuestHooks<'_>,
        until: u64,
    ) -> RunResult<Turn> {
        loop {
            self.state.settle(engine);
            let threads = self.state.threads().expect("it has some");
            let count = threads.all.len();
            let next = (1..=count).map(|n| (threads.current + n) % count);
            let next = next.into_iter().find(|n| {
                let thread = &threads.all[*n];
                thread.exit.is_none() && thread.wait.is_none() && thread.suspended == 0
            });
            let Some(next) = next else {
                let due = threads.all.iter().filter_map(|thread| {
                    let wait = thread.wait.as_ref()?;
                    let timer = match &wait.on {
                        For::Objects(handles, _) => self.state.objects.next_due(handles),
                        For::Input {
                            handles,
                            thread,
                            mask,
                            available,
                        } => {
                            let world = self.state.run_records.world.as_ref();
                            let message = world.and_then(|world| {
                                world.next_input(*thread, engine.cpu.tsc, *mask, *available)
                            });
                            let object = self.state.objects.next_due(handles);
                            message.into_iter().chain(object).min()
                        }
                        _ => None,
                    };
                    Some(timer.unwrap_or(u64::MAX).min(wait.until))
                });
                let due = due.min().filter(|due| *due != u64::MAX);
                let Some(due) = due else {
                    return Err(RunError::Engine(self.deadlock()));
                };
                engine.cpu.tsc = due.max(engine.cpu.tsc);
                continue;
            };
            let threads = self.state.threads_mut().expect("it has some");
            threads.current = next;
            let thread = &mut threads.all[next];
            let now = engine.cpu.tsc;
            engine.cpu = thread.cpu.clone();
            engine.cpu.tsc = now;
            let slots = std::mem::take(&mut thread.slots);
            let (mut start, call) = (thread.start.take(), thread.call.take());
            let later = thread.later.clone().filter(|_| start.is_some());
            let is_new = !std::mem::replace(&mut thread.told, true);
            if let Some(later) = &later {
                start = Some((later.start.0, later.arguments(thread.woken.take())));
            }
            self.state.teb = thread.teb;
            self.state.objects.set_thread(next);
            self.state.fls.put_values(slots);
            if let Some((function, args)) = start {
                if let Some(later) = later {
                    self.count_work(engine, later.entry, 1)
                        .map_err(RunError::Engine)?;
                }
                self.prepare(engine, until, function, args)
                    .map_err(RunError::Engine)?;
                if is_new {
                    match self.tell_all(engine, rest, until, DLL_THREAD_ATTACH)? {
                        RunEnd::Reached => {}
                        stopped => return Ok(Turn::Ended(stopped)),
                    }
                }
            }
            if let Some(call) = call {
                self.answer(engine, call, rest).map_err(RunError::Engine)?;
                let threads = self.state.threads_mut().expect("it has some");
                threads.stopped = false;
                let thread = &mut threads.all[next];
                thread.woken = None;
                if thread.wait.is_some() {
                    self.leave(engine);
                    continue;
                }
            }
            return Ok(Turn::At(engine.reg_read(Register::RIP)));
        }
    }

    /// The registers and the stack a thread starts with.
    fn prepare(
        &self,
        engine: &mut GuestEngine,
        until: u64,
        function: u64,
        args: [u64; 3],
    ) -> Result<()> {
        let layout = self.state.teb_layout;
        let (_, top) = self.state.threads().and_then(Threads::stack).expect("new");
        let sp = top - 0x108;
        teb::write_pointer(engine, &layout, sp, until)?;
        let registers = [Register::RCX, Register::RDX, Register::R8];
        for ((value, register), n) in args.into_iter().zip(registers).zip(1..) {
            match layout.pointer_bytes() {
                4 => teb::write_pointer(engine, &layout, sp + 4 * n, value)?,
                _ => engine.reg_write(register, value),
            }
        }
        engine.reg_write(Register::RSP, sp);
        engine.reg_write(Register::RIP, function);
        Ok(())
    }

    fn end_thread(
        &mut self,
        engine: &mut GuestEngine,
        rest: &mut GuestHooks<'_>,
        until: u64,
        code: u32,
    ) -> RunResult<Turn> {
        let world = self.state.run_records.world.as_mut().expect("a world's");
        if !world.threads.others() {
            // The program ends with its last thread.
            world.end_with(code);
            return Ok(Turn::Ended(RunEnd::Stopped));
        }
        let threads = &mut world.threads;
        let thread = &mut threads.all[threads.current];
        if let Some(later) = &thread.later
            && let Some(ticks) = later.again
        {
            threads.waits += 1;
            thread.start = Some(later.start);
            thread.wait = Some(Wait {
                on: later.on.clone(),
                until: pool::until(engine.cpu.tsc, Some(ticks)),
                order: threads.waits,
                keeps: None,
            });
            let entry = later.entry;
            self.count_work(engine, entry, -1)
                .map_err(RunError::Engine)?;
            self.leave(engine);
            return self.enter_next(engine, rest, until);
        }
        let mut end = self.end_slots(engine, rest, until)?;
        if end == RunEnd::Reached {
            end = self.tell_all(engine, rest, until, DLL_THREAD_DETACH)?;
        }
        if end != RunEnd::Reached {
            return Ok(Turn::Ended(end));
        }
        self.state.fls.take_values();
        let threads = self.state.threads_mut().expect("it has some");
        let current = threads.current;
        let thread = &mut threads.all[current];
        thread.exit = Some(code);
        let (stack, teb, work) = (thread.stack, thread.teb, thread.work);
        self.state.objects.end_thread(current);
        if let Some((stack, _)) = stack {
            for at in [stack, teb] {
                virtual_memory::unmap(engine, &mut self.state, at).map_err(RunError::Engine)?;
            }
        }
        if work != 0 {
            self.count_work(engine, work, -1)
                .map_err(RunError::Engine)?;
        }
        self.enter_next(engine, rest, until)
    }

    /// Keep how often the pool's `work` runs.
    fn count_work(&self, engine: &mut GuestEngine, work: u64, change: i64) -> Result<()> {
        let layout = self.state.teb_layout;
        let at = work + 2 * layout.pointer_bytes();
        let open = teb::read_pointer(engine, &layout, at)?;
        teb::write_pointer(engine, &layout, at, open.wrapping_add_signed(change))
    }

    fn deadlock(&self) -> EmulatorError {
        let threads = self.state.threads().expect("it has some");
        let waits = threads.all.iter().filter(|thread| thread.exit.is_none());
        let waits = waits.map(|thread| {
            let what = match thread.wait.as_ref().map(|wait| &wait.on) {
                None | Some(For::Time) => "is suspended".into(),
                Some(For::Objects(handles, _)) => format!("waits for the objects {handles:#x?}"),
                Some(For::Change(at, _)) => format!("waits for the lock at {at:#x}"),
                Some(For::Wake(at)) => format!("waits for a call that wakes {at:#x}"),
                Some(For::Input { handles, .. }) => {
                    format!("waits for a message or the objects {handles:#x?}")
                }
            };
            format!("thread {} {what}", thread.id)
        });
        let waits = Vec::from_iter(waits).join(", ");
        EmulatorError::HookError(format!("no thread can go on: {waits}"))
    }

    /// Call the destructors of the current thread's slots.
    pub(super) fn end_slots(
        &mut self,
        engine: &mut GuestEngine,
        rest: &mut GuestHooks<'_>,
        until: u64,
    ) -> RunResult<RunEnd> {
        for index in 0..FLS_MAXIMUM_AVAILABLE {
            let slots = &self.state.fls;
            let (Some(callback), value @ 1..) = (slots.callback(index), slots.get(index)) else {
                continue;
            };
            let what = format!("the destructor of slot {index}");
            let end = (callback, value, what, false);
            match self.tell(engine, rest, until, &end, 0)? {
                RunEnd::Reached => self.state.fls.set(index, 0),
                stopped => return Ok(stopped),
            }
        }
        Ok(RunEnd::Reached)
    }

    /// Tell the modules that a thread starts or ends.
    fn tell_all(
        &mut self,
        engine: &mut GuestEngine,
        rest: &mut GuestHooks<'_>,
        until: u64,
        reason: u64,
    ) -> RunResult<RunEnd> {
        let threads = self.state.threads().expect("it has some");
        let mut starts = threads.starts.clone();
        if reason == DLL_THREAD_DETACH {
            // The program's own are last both times.
            let own = starts.pop();
            starts.reverse();
            starts.extend(own);
        }
        for start in starts.iter().flatten() {
            let quiet = &self.state.threads().expect("it has some").quiet;
            if start.3 && quiet.contains(&start.1) {
                continue;
            }
            match self.tell(engine, rest, until, start, reason)? {
                RunEnd::Reached => {}
                stopped => return Ok(stopped),
            }
        }
        Ok(RunEnd::Reached)
    }

    /// Call a module's function.
    pub(super) fn tell(
        &mut self,
        engine: &mut GuestEngine,
        rest: &mut GuestHooks<'_>,
        until: u64,
        (entry, base, what, answers): &Start,
        reason: u64,
    ) -> RunResult<RunEnd> {
        let width = self.state.teb_layout.pointer_bytes() as usize;
        let before = engine.cpu.clone();
        let args = [until, *base, reason, 1];
        let sp = (engine.reg_read(Register::RSP) - 0x100) / 16 * 16 - 8;
        for (value, n) in args.into_iter().zip(0..) {
            let at = sp + n * width as u64;
            let written = engine.memory.write(at, &value.to_le_bytes()[..width]);
            written.map_err(RunError::Engine)?;
        }
        engine.reg_write(Register::RSP, sp);
        engine.reg_write(Register::RIP, *entry);
        if width == 8 {
            let registers = [Register::RCX, Register::RDX, Register::R8];
            for (value, register) in args[1..].iter().zip(registers) {
                engine.reg_write(register, *value);
            }
        }
        let end = self.run_guest(engine, rest, *entry, until, what)?;
        if end == RunEnd::Reached {
            if *answers && reason == DLL_PROCESS_ATTACH && engine.reg_read(Register::EAX) == 0 {
                let error = format!("the program did not start: {what} returned 0");
                return Err(RunError::Engine(EmulatorError::HookError(error)));
            }
            let now = engine.cpu.tsc;
            engine.cpu = before;
            engine.cpu.tsc = now;
        }
        Ok(end)
    }
}
