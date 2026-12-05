//! The memory of another process, and the code that the program starts in it. None of
//! it runs: the run's result says what was written, and what was to run.

use std::collections::BTreeMap;

use remu64::{CpuState, Register, Result};

use super::disk::mapped;
use super::processes::{self, Object, thread_of};
use super::{Row, grow, world_of};
use crate::thread_context::GPR_ENCODING_ORDER;
use crate::winapi::object::CreateOutcome;
use crate::winapi::{ApiCall, GuestEngine, ShimAbi, probe_work};

const PARTIAL_COPY: u32 = 299;
const INVALID_ADDRESS: u32 = 487;
const INVALID_PARAMETER: u32 = 87;
const NO_ACCESS: u32 = 998;
const MEM_RELEASE: u32 = 0x8000;
const CREATE_SUSPENDED: u32 = 4;

const PAGE: u64 = 0x1000;
const STEP: u64 = 0x1_0000;
/// The PEB of every other process, and where the memory it is given begins.
pub(super) const PEB: u64 = 0x100_0000;
const FIRST: u64 = 0x200_0000;
/// Where its program is, at both widths, and the room that takes.
const IMAGES: (u64, u64) = (0x40_0000, 0x1_4000_0000);
const IMAGE_SIZE: u64 = 0x10_0000;
/// Where a new thread begins: its function is in a register.
const THREAD_START: u64 = 0x77a0_1000;

/// Code that was to run in another process.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorldThread {
    /// Its first instruction, in that process.
    pub va: u64,
    /// The function of Windows there, if it is one: `LoadLibraryA` loads a library.
    pub function: Option<String>,
    /// What it is given.
    pub argument: u64,
}

#[derive(Clone)]
struct Area {
    end: u64,
    protect: u32,
    /// The program itself or its PEB, whose bytes are not known.
    image: bool,
}

/// What is known of another process's memory.
#[derive(Clone)]
pub(super) struct Memory {
    areas: BTreeMap<u64, Area>,
    /// Pages with a protection of their own.
    protects: BTreeMap<u64, u32>,
    written: BTreeMap<u64, Vec<u8>>,
    /// What was written to memory it no longer has.
    freed: Vec<(u64, Vec<u8>)>,
    image: u64,
    threads: Vec<WorldThread>,
    cpu: Option<Box<CpuState>>,
}

impl Memory {
    pub fn new(width: u64) -> Self {
        let image = if width == 4 { IMAGES.0 } else { IMAGES.1 };
        let program = Area {
            end: image + IMAGE_SIZE,
            protect: 2,
            image: true,
        };
        let peb = Area {
            end: PEB + PAGE,
            protect: 4,
            image: true,
        };
        Self {
            areas: BTreeMap::from([(image, program), (PEB, peb)]),
            protects: BTreeMap::new(),
            written: BTreeMap::new(),
            freed: Vec::new(),
            image,
            threads: Vec::new(),
            cpu: None,
        }
    }

    /// What was written to it, by address, and the code that was to run.
    #[cfg(feature = "emulate")]
    pub fn told(self) -> (Vec<(u64, Vec<u8>)>, Vec<WorldThread>) {
        let mut written = self.freed;
        written.extend(self.written);
        (written, self.threads)
    }

    fn area(&self, at: u64) -> Option<(u64, &Area)> {
        let (start, area) = self.areas.range(..=at).next_back()?;
        (at < area.end).then_some((*start, area))
    }

    /// What is in memory at `at`; `None` is not known.
    fn byte(&self, at: u64, image: bool) -> Option<u8> {
        let known = self.written.range(..=at).next_back();
        let known = known.and_then(|(start, bytes)| bytes.get((at - start) as usize));
        known.copied().or((!image).then_some(0))
    }

    /// Keep `bytes`, which lie in one area, with their neighbours in it.
    fn write(&mut self, at: u64, bytes: &[u8], area: u64) {
        let before = self.written.range(area..=at).next_back();
        let before = before.filter(|(start, own)| *start + own.len() as u64 >= at);
        let start = before.map_or(at, |(start, _)| *start);
        let mut own = self.written.remove(&start).unwrap_or_default();
        let from = (at - start) as usize;
        let kept = bytes.len().min(own.len() - from);
        own[from..from + kept].copy_from_slice(&bytes[..kept]);
        own.extend_from_slice(&bytes[kept..]);
        let end = at + bytes.len() as u64;
        let last = self.areas[&area].end;
        while let Some((next, _)) = self.written.range(start..=end.min(last - 1)).next_back() {
            let next = *next;
            let after = self.written.remove(&next).expect("just found");
            let have = start + own.len() as u64;
            own.extend(after.iter().skip((have - next) as usize));
        }
        self.written.insert(start, own);
    }

    /// Bytes of a section, if anything is in them.
    pub fn put(&mut self, base: u64, bytes: &[u8]) {
        if self.areas.contains_key(&base) && bytes.iter().any(|byte| *byte != 0) {
            self.write(base, bytes, base);
        }
    }

    fn release(&mut self, base: u64) -> bool {
        let Some(area) = self.areas.remove(&base) else {
            return false;
        };
        let own = Vec::from_iter(self.written.range(base..area.end).map(|(at, _)| *at));
        for at in own {
            let bytes = self.written.remove(&at).expect("just listed");
            self.freed.push((at, bytes));
        }
        self.protects
            .retain(|page, _| *page < base || *page >= area.end);
        true
    }
}

fn memory<'a>(call: &'a mut ApiCall<'_>, n: usize) -> &'a mut Memory {
    let width = call.teb_layout().pointer_bytes();
    processes::memory(world_of(call), n, width)
}

/// `VirtualAllocEx` for process `n`.
pub(in crate::winapi) fn allocate(
    call: &mut ApiCall<'_>,
    n: usize,
    (address, size): (u64, u64),
    protect: u32,
) -> Result<u64> {
    let memory = memory(call, n);
    if size == 0 || size > 1 << 46 {
        call.set_last_error(INVALID_PARAMETER)?;
        return Ok(0);
    }
    if let Some((start, area)) = memory.area(address).filter(|_| address != 0) {
        // Memory that was only reserved, or is there already.
        if address + size > area.end || area.image {
            call.set_last_error(INVALID_ADDRESS)?;
            return Ok(0);
        }
        return Ok((address - address % PAGE).max(start));
    }
    let mut start = address - address % STEP;
    if address == 0 {
        start = FIRST;
        for (next, area) in memory.areas.range(FIRST..) {
            if next - start >= size.next_multiple_of(STEP) {
                break;
            }
            start = area.end.next_multiple_of(STEP);
        }
    }
    let end = start.max(address).saturating_add(size);
    let end = end.next_multiple_of(PAGE);
    let taken = memory.area(start).is_some() || memory.areas.range(start..end).next().is_some();
    if taken || start == 0 {
        call.set_last_error(INVALID_ADDRESS)?;
        return Ok(0);
    }
    let area = Area {
        end,
        protect,
        image: false,
    };
    memory.areas.insert(start, area);
    Ok(start)
}

/// `VirtualFreeEx` for process `n`.
pub(in crate::winapi) fn free(
    call: &mut ApiCall<'_>,
    n: usize,
    base: u64,
    kind: u32,
) -> Result<u64> {
    if kind != MEM_RELEASE {
        return Err(call.fail("only whole areas of another process are freed"));
    }
    let free = memory(call, n).release(base);
    if !free {
        call.set_last_error(INVALID_ADDRESS)?;
    }
    Ok(free.into())
}

/// Take the area of process `n` that has `at` away, and say where it began.
pub(super) fn take_away(call: &mut ApiCall<'_>, n: usize, at: u64) -> Option<u64> {
    let memory = memory(call, n);
    let (start, _) = memory.area(at)?;
    memory.release(start);
    Some(start)
}

/// Put what a section has into the view of it at `base`.
pub(super) fn put(call: &mut ApiCall<'_>, n: usize, base: u64, bytes: &[u8]) {
    memory(call, n).put(base, bytes);
}

/// Change the protection of memory of process `n`: the one it had.
pub(in crate::winapi) fn protect(
    call: &mut ApiCall<'_>,
    n: usize,
    (address, size): (u64, u64),
    new: u32,
) -> Result<Option<u32>> {
    let first = address - address % PAGE;
    let end = address.saturating_add(size);
    let memory = memory(call, n);
    let Some((_, area)) = memory.area(address).filter(|(_, area)| end <= area.end) else {
        return Ok(None);
    };
    let old = memory.protects.get(&first).copied().unwrap_or(area.protect);
    let mut page = first;
    while page < end {
        grow(call, 16)?;
        self::memory(call, n).protects.insert(page, new);
        page += PAGE;
    }
    Ok(Some(old))
}

/// `ReadProcessMemory` and `WriteProcessMemory` for process `n`, whose memory is at `at`.
pub(in crate::winapi) fn copy(
    call: &mut ApiCall<'_>,
    n: usize,
    at: u64,
    own: u64,
    writes: bool,
) -> Result<u64> {
    let (size, count_at) = (call.arg(3)?, call.arg(4)?);
    mapped::share(call, n)?;
    if writes && mapped::is_view(call, n, at, size) {
        return Err(call.fail("writing to a section in another process is not modelled"));
    }
    let width = call.teb_layout().pointer_bytes();
    let mut done = 0;
    let mut page = [0; PAGE as usize];
    while done < size {
        let (from, to) = (at.wrapping_add(done), own.wrapping_add(done));
        let part = (PAGE - from % PAGE).min(size - done) as usize;
        let bytes = &mut page[..part];
        let memory = memory(call, n);
        // The program's first address is all that is known of the PEB.
        let is_base = from == PEB + 2 * width && part as u64 == width;
        if !writes && is_base && memory.byte(from, true).is_none() {
            bytes.copy_from_slice(&memory.image.to_le_bytes()[..part]);
            probe_work::write(call.engine(), to, bytes)?;
            done += part as u64;
            continue;
        }
        let Some((area, image)) = memory.area(from).map(|(at, area)| (at, area.image)) else {
            break;
        };
        if writes {
            grow(call, part as u64)?;
            probe_work::read(call.engine_ref(), to, bytes)?;
            self::memory(call, n).write(from, bytes, area);
        } else {
            for (at, byte) in (from..).zip(bytes.iter_mut()) {
                let Some(known) = memory.byte(at, image) else {
                    return Err(call.fail("that memory of another process is not known"));
                };
                *byte = known;
            }
            probe_work::write(call.engine(), to, bytes)?;
        }
        done += part as u64;
    }
    if count_at != 0 {
        call.write_pointer(count_at, done)?;
    }
    if done == size {
        return Ok(1);
    }
    let none = writes && done == 0;
    call.set_last_error(if none { NO_ACCESS } else { PARTIAL_COPY })?;
    Ok(0)
}

/// The function of Windows' own libraries at `va`.
#[cfg(feature = "emulate")]
fn system_function(call: &ApiCall<'_>, va: u64) -> Option<String> {
    let world = call.state().run_records.world.as_ref();
    world.and_then(|world| world.system.name_of(va))
}

#[cfg(not(feature = "emulate"))]
fn system_function(_: &ApiCall<'_>, _: u64) -> Option<String> {
    None
}

fn runs(call: &mut ApiCall<'_>, n: usize, va: u64, argument: u64) -> Result<()> {
    grow(call, 64)?;
    let state = call.state();
    let names = &state.trampolines;
    let function = match names.contains(va) {
        true => names.name_at(va).ok().map(str::to_string),
        false => system_function(call, va),
    };
    memory(call, n).threads.push(WorldThread {
        va,
        function,
        argument,
    });
    Ok(())
}

/// Start a thread of process `n`, which has ended when it is looked at.
pub(in crate::winapi) fn start(
    call: &mut ApiCall<'_>,
    n: usize,
    (va, argument): (u64, u64),
    flags: u32,
) -> Result<u64> {
    if flags & CREATE_SUSPENDED != 0 {
        return Err(call.fail("a suspended thread in another process is not modelled"));
    }
    runs(call, n, va, argument)?;
    let CreateOutcome::Created(handle) = call.state_mut().objects.create_event(true, true, None)
    else {
        return Err(call.fail("there is no room for a handle"));
    };
    let id = call.state().objects.id_of(handle).expect("just made");
    processes::name(call, id, Object::Remote(n));
    Ok(handle)
}

/// `DWORD QueueUserAPC(PAPCFUNC, HANDLE thread, ULONG_PTR)`: for another process's.
fn queue(call: &mut ApiCall<'_>) -> Result<u64> {
    let (va, thread, argument) = (call.arg(0)?, call.arg_handle(1)?, call.arg(2)?);
    let Some(n) = thread_of(call, thread) else {
        return Err(call.fail("only a call for another process's thread is modelled"));
    };
    runs(call, n, va, argument)?;
    Ok(1)
}

/// `NTSTATUS NtQueueApcThread(HANDLE thread, PVOID, PVOID, PVOID, PVOID)`.
fn queue_itself(call: &mut ApiCall<'_>) -> Result<u64> {
    let (thread, va, argument) = (call.arg_handle(0)?, call.arg(1)?, call.arg(2)?);
    let Some(n) = thread_of(call, thread) else {
        return Err(call.fail("only a call for another process's thread is modelled"));
    };
    runs(call, n, va, argument)?;
    Ok(0)
}

/// Let `body` see the engine with the registers of the first thread of the process that
/// `thread` belongs to; `None` if that is the program's own.
pub(in crate::winapi) fn with_registers(
    call: &mut ApiCall<'_>,
    thread: u64,
    body: impl FnOnce(&mut ApiCall<'_>) -> Result<()>,
) -> Result<Option<()>> {
    let Some(n) = thread_of(call, thread) else {
        return Ok(None);
    };
    let memory = memory(call, n);
    let (entry, cpu) = (memory.image + PAGE, memory.cpu.take());
    let x86 = call.teb_layout().pointer_bytes() == 4;
    let (function, argument) = match x86 {
        true => (Register::RAX, Register::RBX),
        false => (Register::RCX, Register::RDX),
    };
    let engine = call.engine();
    let own = engine.cpu.clone();
    if let Some(cpu) = cpu {
        engine.cpu = *cpu;
    } else {
        for register in GPR_ENCODING_ORDER {
            engine.try_reg_write(register, 0)?;
        }
        engine.try_reg_write(function, entry)?;
        engine.try_reg_write(argument, PEB)?;
        engine.try_reg_write(Register::RIP, THREAD_START)?;
    }
    let goes = |engine: &GuestEngine| match engine.try_reg_read(Register::RIP)? {
        THREAD_START => engine.try_reg_read(function),
        own => Ok(own),
    };
    let before = goes(call.engine())?;
    let result = body(call);
    let after = goes(call.engine());
    let cpu = std::mem::replace(&mut call.engine().cpu, own);
    self::memory(call, n).cpu = Some(Box::new(cpu));
    result?;
    let after = after?;
    if after != before {
        runs(call, n, after, PEB)?;
    }
    Ok(Some(()))
}

pub(super) const ROWS: &[Row] = &[
    ("QueueUserAPC", ShimAbi::stdcall(3), queue),
    ("NtQueueApcThread", ShimAbi::stdcall(5), queue_itself),
];
