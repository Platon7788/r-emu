//! Pipes. What is written waits in them without a limit, so no write has to wait. Only the
//! program itself is at the other end: no other process speaks to it.

use std::collections::BTreeMap;

use remu64::Result;

use super::disk::answer;
use super::network::{ACTIVITY, stir, taken, wait, waited};
use super::tree::{Done, Failure, issue};
use super::{ApiCall, Row, ShimAbi, probe_work, text, world_of};
use crate::winapi::object::INVALID_HANDLE_VALUE;

const NOT_FOUND: u32 = 2;
const ACCESS_DENIED: u32 = 5;
const INVALID_HANDLE: u32 = 6;
const INVALID_PARAMETER: u32 = 87;
const BROKEN: u32 = 109;
const TIMED_OUT: u32 = 121;
const BAD_PIPE: u32 = 230;
const BUSY: u32 = 231;
const NO_DATA: u32 = 232;
const NOT_CONNECTED: u32 = 233;
pub(super) const MORE_DATA: u32 = 234;
const CONNECTED: u32 = 535;
const LISTENING: u32 = 536;

const PREFIX: &str = r"\\.\pipe\";

#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    Listens,
    Connected,
    Disconnected,
}

/// Side 0 reads a pipe without a name, or made one with a name.
#[derive(Clone)]
struct Pipe {
    name: String,
    most: u32,
    /// What was written stays apart.
    messages: bool,
    state: State,
    /// `ConnectNamedPipe` waits.
    awaited: bool,
    open: [bool; 2],
    reads: [bool; 2],
    writes: [bool; 2],
    /// Whether a side reads one message at a time.
    by_message: [bool; 2],
    /// What a side has not read yet.
    data: [Vec<Vec<u8>>; 2],
}

impl Pipe {
    fn new(name: String, state: State) -> Self {
        Pipe {
            name,
            most: 1,
            messages: false,
            state,
            awaited: false,
            open: [true, state == State::Connected],
            reads: [true, false],
            writes: [false, true],
            by_message: [false; 2],
            data: Default::default(),
        }
    }

    /// Whether both sides are, or were, there.
    fn check(&self, listens: u32) -> Done<()> {
        match self.state {
            State::Listens => Err(Failure::Code(listens)),
            State::Disconnected => Err(Failure::Code(NOT_CONNECTED)),
            State::Connected => Ok(()),
        }
    }

    /// What a read of `size` bytes gets, and how much is left of the message.
    fn first(&self, side: usize, size: usize) -> (Vec<u8>, usize) {
        let data = &self.data[side];
        if self.by_message[side] {
            let message = data.first().map_or(&[][..], |message| message);
            let part = &message[..message.len().min(size)];
            return (part.to_vec(), message.len() - part.len());
        }
        let all = data.iter().flatten().copied();
        (all.take(size).collect(), 0)
    }

    fn remove(&mut self, side: usize, mut count: usize) {
        let data = &mut self.data[side];
        let message = self.by_message[side];
        while let Some(first) = data.first_mut() {
            let part = first.len().min(count);
            first.drain(..part);
            count -= part;
            if !first.is_empty() {
                return;
            }
            data.remove(0);
            if message || count == 0 {
                return;
            }
        }
    }
}

#[derive(Clone, Default)]
pub(super) struct Pipes {
    all: Vec<Pipe>,
    /// The pipe and the side a handle's object is.
    ends: BTreeMap<u32, (usize, usize)>,
}

impl Pipes {
    /// `true` when it was an end of a pipe, and who waits has to look again.
    pub fn closed(&mut self, object: u32) -> bool {
        let Some((pipe, side)) = self.ends.remove(&object) else {
            return false;
        };
        self.all[pipe].open[side] = false;
        true
    }

    /// The pipes with this name that are there.
    fn named(&self, name: &str) -> Vec<usize> {
        let is = |pipe: &Pipe| {
            pipe.open[0] && !pipe.name.is_empty() && pipe.name.eq_ignore_ascii_case(name)
        };
        let all = self.all.iter().enumerate();
        all.filter_map(|(n, pipe)| is(pipe).then_some(n)).collect()
    }
}

fn pipes<'a>(call: &'a mut ApiCall<'_>) -> &'a mut Pipes {
    &mut world_of(call).pipes
}

/// The end of a pipe `handle` is.
pub(super) fn end(call: &mut ApiCall<'_>, handle: u64) -> Option<u32> {
    let object = call.state().objects.foreign_object(handle)?;
    pipes(call).ends.contains_key(&object).then_some(object)
}

fn pipe<'a>(call: &'a mut ApiCall<'_>, object: u32) -> (&'a mut Pipe, usize) {
    let pipes = pipes(call);
    let (pipe, side) = pipes.ends[&object];
    (&mut pipes.all[pipe], side)
}

/// The end at argument 0.
fn own(call: &mut ApiCall<'_>) -> Done<u32> {
    let handle = call.arg_handle(0)?;
    end(call, handle).ok_or(Failure::Code(INVALID_HANDLE))
}

fn end_of(call: &mut ApiCall<'_>, pipe: usize, side: usize) -> Done<u64> {
    let (handle, object) = issue(call, "File")?;
    pipes(call).ends.insert(object, (pipe, side));
    Ok(handle)
}

/// `BOOL CreatePipe(PHANDLE read, PHANDLE write, LPSECURITY_ATTRIBUTES, DWORD)`.
fn create(call: &mut ApiCall<'_>) -> Result<u64> {
    answer(call, 0, |call| {
        let pipes = pipes(call);
        let number = pipes.all.len();
        pipes.all.push(Pipe::new(String::new(), State::Connected));
        for side in 0..2 {
            let (to, handle) = (call.arg(side)?, end_of(call, number, side)?);
            call.write_pointer(to, handle)?;
        }
        Ok(1)
    })
}

/// The name of a pipe, when `path` is one.
pub(super) fn name_of(path: &str) -> Option<&str> {
    let start = path.get(..PREFIX.len())?;
    let is = start.replace('?', ".").eq_ignore_ascii_case(PREFIX);
    is.then(|| &path[PREFIX.len()..])
}

/// `HANDLE CreateNamedPipe(LPCTSTR name, DWORD open, DWORD mode, DWORD most, DWORD out, DWORD
/// in, DWORD timeout, LPSECURITY_ATTRIBUTES)`.
fn create_named(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    answer(call, INVALID_HANDLE_VALUE, |call| {
        let path = text(call, 0, wide)?;
        let (open, mode, most) = (call.arg_u32(1)?, call.arg_u32(2)?, call.arg_u32(3)?);
        let Some(name) = name_of(&path) else {
            return Err(Failure::Code(123));
        };
        // Reading by message needs messages.
        if !(1..=255).contains(&most) || open & 3 == 0 || mode & 6 == 2 {
            return Err(Failure::Code(INVALID_PARAMETER));
        }
        if mode & 1 != 0 {
            return Err(call
                .fail("a pipe that does not wait is not modelled")
                .into());
        }
        let known = pipes(call).named(name);
        if let Some(first) = known.first() {
            let most = pipes(call).all[*first].most;
            // `FILE_FLAG_FIRST_PIPE_INSTANCE`.
            if open & 0x8_0000 != 0 {
                return Err(Failure::Code(ACCESS_DENIED));
            }
            if most != 255 && known.len() >= most as usize {
                return Err(Failure::Code(BUSY));
            }
        }
        let mut pipe = Pipe::new(name.to_string(), State::Listens);
        pipe.most = most;
        pipe.messages = mode & 4 != 0;
        pipe.by_message[0] = mode & 2 != 0;
        pipe.reads = [open & 1 != 0, open & 2 != 0];
        pipe.writes = [open & 2 != 0, open & 1 != 0];
        let pipes = pipes(call);
        pipes.all.push(pipe);
        let number = pipes.all.len() - 1;
        let handle = end_of(call, number, 0)?;
        stir(call);
        call.set_last_error(0)?;
        Ok(handle)
    })
}

/// `CreateFile` for the pipe with this name.
pub(super) fn open(call: &mut ApiCall<'_>, name: &str, asked: u32) -> Done<u64> {
    let known = pipes(call).named(name);
    if known.is_empty() {
        return Err(Failure::Code(NOT_FOUND));
    }
    let all = &mut pipes(call).all;
    let free = known.into_iter().find(|n| all[*n].state == State::Listens);
    let number = free.ok_or(Failure::Code(BUSY))?;
    let pipe = &mut all[number];
    let (reads, writes) = (asked & 0x9000_0000 != 0, asked & 0x5000_0000 != 0);
    if reads && !pipe.reads[1] || writes && !pipe.writes[1] {
        return Err(Failure::Code(ACCESS_DENIED));
    }
    (pipe.state, pipe.open[1]) = (State::Connected, true);
    (pipe.reads[1], pipe.writes[1], pipe.by_message[1]) = (reads, writes, false);
    let handle = end_of(call, number, 1)?;
    stir(call);
    call.set_last_error(0)?;
    Ok(handle)
}

/// `BOOL ConnectNamedPipe(HANDLE, LPOVERLAPPED)`: wait for the other side.
fn connect(call: &mut ApiCall<'_>) -> Result<u64> {
    answer(call, 0, |call| {
        let object = own(call)?;
        if call.arg(1)? != 0 {
            return Err(call.fail("an overlapped connection is not modelled").into());
        }
        let (pipe, side) = pipe(call, object);
        if side != 0 || pipe.name.is_empty() {
            return Err(Failure::Code(INVALID_PARAMETER));
        }
        if pipe.state == State::Connected {
            let (awaited, there) = (pipe.awaited, pipe.open[1]);
            pipe.awaited = false;
            waited(call);
            return match (awaited, there) {
                (true, _) => Ok(1),
                (_, true) => Err(Failure::Code(CONNECTED)),
                _ => Err(Failure::Code(NO_DATA)),
            };
        }
        (pipe.state, pipe.awaited) = (State::Listens, true);
        stir(call);
        wait(call, u32::MAX, "a program that connects to the pipe")?;
        Ok(0)
    })
}

/// `BOOL DisconnectNamedPipe(HANDLE)`. What was not read is lost.
fn disconnect(call: &mut ApiCall<'_>) -> Result<u64> {
    answer(call, 0, |call| {
        let object = own(call)?;
        let (pipe, _) = pipe(call, object);
        if pipe.state == State::Disconnected {
            return Err(Failure::Code(NOT_CONNECTED));
        }
        (pipe.state, pipe.data) = (State::Disconnected, Default::default());
        stir(call);
        Ok(1)
    })
}

/// `BOOL WaitNamedPipe(LPCTSTR, DWORD)`.
fn wait_for(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    answer(call, 0, |call| {
        let (path, timeout) = (text(call, 0, wide)?, call.arg_u32(1)?);
        let name = name_of(&path).unwrap_or_default();
        let known = pipes(call).named(name);
        let all = &pipes(call).all;
        if known.is_empty() || known.iter().any(|n| all[*n].state == State::Listens) {
            waited(call);
            return match known.is_empty() {
                true => Err(Failure::Code(NOT_FOUND)),
                false => Ok(1),
            };
        }
        // The usual time.
        let timeout = if timeout == 0 { 50 } else { timeout };
        if wait(call, timeout, "a pipe that is free")? {
            return Ok(0);
        }
        Err(Failure::Code(TIMED_OUT))
    })
}

/// `BOOL PeekNamedPipe(HANDLE, LPVOID, DWORD, LPDWORD read, LPDWORD all, LPDWORD left)`.
fn peek(call: &mut ApiCall<'_>) -> Result<u64> {
    answer(call, 0, |call| {
        let (object, size) = (own(call)?, call.arg_u32(2)?);
        let (pipe, side) = pipe(call, object);
        if !pipe.reads[side] {
            return Err(Failure::Code(ACCESS_DENIED));
        }
        pipe.check(BAD_PIPE)?;
        if pipe.data[side].is_empty() && !pipe.open[1 - side] {
            return Err(Failure::Code(BROKEN));
        }
        let all: usize = pipe.data[side].iter().map(Vec::len).sum();
        let (part, left) = pipe.first(side, size as usize);
        let to = call.arg(1)?;
        if to != 0 {
            probe_work::write(call.engine(), to, &part)?;
        }
        let read = if to == 0 { 0 } else { part.len() };
        for (index, value) in [(3, read), (4, all), (5, left)] {
            let at = call.arg(index)?;
            if at != 0 {
                call.write_u32(at, value as u32)?;
            }
        }
        Ok(1)
    })
}

/// `BOOL SetNamedPipeHandleState(HANDLE, LPDWORD mode, LPDWORD, LPDWORD)`.
fn set_mode(call: &mut ApiCall<'_>) -> Result<u64> {
    answer(call, 0, |call| {
        let (object, at) = (own(call)?, call.arg(1)?);
        let mode = if at == 0 { 0 } else { call.read_u32(at)? };
        if mode & 1 != 0 {
            return Err(call
                .fail("a pipe that does not wait is not modelled")
                .into());
        }
        let (pipe, side) = pipe(call, object);
        if mode & !2 != 0 || mode != 0 && !pipe.messages {
            return Err(Failure::Code(INVALID_PARAMETER));
        }
        if at != 0 {
            pipe.by_message[side] = mode != 0;
        }
        Ok(1)
    })
}

/// `ReadFile`: how many bytes there were, or the last error. With [`MORE_DATA`] the
/// program got as many as it asked for. `None`: it waits.
pub(super) fn read(
    call: &mut ApiCall<'_>,
    object: u32,
    to: u64,
    size: u32,
) -> Done<Option<std::result::Result<u64, u32>>> {
    let (pipe, side) = pipe(call, object);
    if !pipe.reads[side] {
        return Err(Failure::Code(ACCESS_DENIED));
    }
    pipe.check(LISTENING)?;
    if pipe.data[side].is_empty() {
        if !pipe.open[1 - side] {
            waited(call);
            return Err(Failure::Code(BROKEN));
        }
        wait(call, u32::MAX, "a pipe nothing is written to")?;
        return Ok(None);
    }
    let (part, left) = pipe.first(side, size as usize);
    probe_work::write(call.engine(), to, &part)?;
    let (pipe, _) = self::pipe(call, object);
    pipe.remove(side, part.len());
    waited(call);
    Ok(Some(match left {
        0 => Ok(part.len() as u64),
        _ => Err(MORE_DATA),
    }))
}

/// `WriteFile`.
pub(super) fn write(call: &mut ApiCall<'_>, object: u32, from: u64, size: u32) -> Done<u64> {
    let (pipe, side) = pipe(call, object);
    if !pipe.writes[side] {
        return Err(Failure::Code(ACCESS_DENIED));
    }
    pipe.check(LISTENING)?;
    if !pipe.open[1 - side] {
        return Err(Failure::Code(NO_DATA));
    }
    let data = taken(call, &[(from, size)])?;
    let (pipe, _) = self::pipe(call, object);
    if !data.is_empty() || pipe.messages {
        pipe.data[1 - side].push(data);
    }
    stir(call);
    Ok(size.into())
}

/// Where who waits for a pipe waits.
pub(super) const WAITING: u64 = ACTIVITY;

pub(super) const PAIRS: &[Row] = pairs! {
    "CreateNamedPipeA" "CreateNamedPipeW" 8 create_named;
    "WaitNamedPipeA" "WaitNamedPipeW" 2 wait_for;
};

pub(super) const ROWS: &[Row] = &[
    ("CreatePipe", ShimAbi::stdcall(4), create),
    ("ConnectNamedPipe", ShimAbi::stdcall(2), connect),
    ("DisconnectNamedPipe", ShimAbi::stdcall(1), disconnect),
    ("PeekNamedPipe", ShimAbi::stdcall(6), peek),
    ("SetNamedPipeHandleState", ShimAbi::stdcall(4), set_mode),
];
