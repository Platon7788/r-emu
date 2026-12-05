//! Messages: the queue of each thread, and what windows do with them.

use std::collections::{BTreeMap, VecDeque};

use remu64::Result;

use super::windows::{
    self, End, INVALID_WINDOW, SCREEN, Step, known, talk, tell, thread_of, window,
};
use super::{Row, encode, grow, hooks, text_at, world_of};
use crate::winapi::clock::{self, TICKS_PER_MILLISECOND};
use crate::winapi::record::Record;
use crate::winapi::threads::For;
use crate::winapi::{ApiCall, ShimAbi, probe_work};

const INVALID_THREAD: u32 = 1444;
const TOO_MANY: u32 = 1816;
/// How many messages a thread can have.
const MOST: usize = 10_000;

const CLOSE: u32 = 0x10;
const QUIT: u32 = 0x12;
const TIMER: u32 = 0x113;
const SYSTEM_COMMAND: u32 = 0x112;
const SC_CLOSE: u64 = 0xF060;
/// `HWND_BROADCAST`.
const EVERYONE: u64 = 0xFFFF;
/// The messages of a thread that are for no window.
const NO_WINDOW: u64 = 0xFFFF_FFFF;
/// Timers are never faster.
const SHORTEST: u32 = 10;

#[derive(Clone, Copy)]
struct Message {
    window: u64,
    kind: u32,
    wide: u64,
    long: u64,
    time: u32,
}

#[derive(Clone)]
struct Timer {
    thread: u64,
    window: u64,
    number: u64,
    function: u64,
    ticks: u64,
    due: u64,
}

#[derive(Clone, Default)]
pub(super) struct Queues {
    posted: BTreeMap<u64, VecDeque<Message>>,
    quits: BTreeMap<u64, u32>,
    /// The newest is first.
    timers: VecDeque<Timer>,
    /// How many timers without a window there were.
    made: u64,
}

impl Queues {
    /// A window is gone.
    pub fn forget(&mut self, window: u64) {
        self.timers.retain(|own| own.window != window);
        for queue in self.posted.values_mut() {
            queue.retain(|own| own.window != window);
        }
    }

    /// The next message of a thread that `is_wanted`.
    fn next(
        &mut self,
        thread: u64,
        now: u64,
        removes: bool,
        is_wanted: impl Fn(u64, u32) -> bool,
    ) -> Option<Message> {
        let time = (now / TICKS_PER_MILLISECOND) as u32;
        if let Some(queue) = self.posted.get_mut(&thread)
            && let Some(at) = queue.iter().position(|own| is_wanted(own.window, own.kind))
        {
            return if removes {
                queue.remove(at)
            } else {
                queue.get(at).copied()
            };
        }
        let quit = self.quits.get(&thread).copied();
        if let Some(code) = quit {
            if removes {
                self.quits.remove(&thread);
            }
            return Some(Message {
                window: 0,
                kind: QUIT,
                wide: code.into(),
                long: 0,
                time,
            });
        }
        let mut timers = self.timers.iter_mut();
        let timer = timers
            .find(|own| own.thread == thread && own.due <= now && is_wanted(own.window, TIMER))?;
        if removes {
            timer.due = now + timer.ticks;
        }
        Some(Message {
            window: timer.window,
            kind: TIMER,
            wide: timer.number,
            long: timer.function,
            time,
        })
    }
}

/// Put a message into the queue of `thread`.
fn post_to(call: &mut ApiCall<'_>, thread: u64, message: [u64; 4]) -> Result<u64> {
    let time = clock::tick_count(call.engine()) as u32;
    grow(call, size_of::<Message>() as u64)?;
    let queue = world_of(call)
        .windows
        .queues
        .posted
        .entry(thread)
        .or_default();
    if queue.len() >= MOST {
        call.set_last_error(TOO_MANY)?;
        return Ok(0);
    }
    let [window, kind, wide, long] = message;
    queue.push_back(Message {
        window,
        kind: kind as u32,
        wide,
        long,
        time,
    });
    call.wake(thread, true);
    Ok(1)
}

/// Four arguments that are a message.
fn message(call: &mut ApiCall<'_>, first: usize) -> Result<[u64; 4]> {
    Ok([
        window(call, first)?,
        call.arg_u32(first + 1)?.into(),
        call.arg(first + 2)?,
        call.arg(first + 3)?,
    ])
}

/// `BOOL PostMessage(HWND, UINT, WPARAM, LPARAM)`.
fn post(call: &mut ApiCall<'_>, _: bool) -> Result<u64> {
    let message = message(call, 0)?;
    if message[0] == EVERYONE {
        return Err(call.fail("a message for every window is not modelled"));
    }
    if message[0] == 0 {
        let thread = thread_of(call)?;
        return post_to(call, thread, message);
    }
    if known(call, 0)?.is_none() {
        return Ok(0);
    }
    post_to_window(call, message)
}

/// Post to a window, if it is there and the program's.
pub(super) fn post_to_window(call: &mut ApiCall<'_>, message: [u64; 4]) -> Result<u64> {
    match world_of(call).windows.all.get(&message[0]) {
        Some(own) if own.procedure != 0 => {
            let thread = own.owner.1;
            post_to(call, thread, message)
        }
        _ => Ok(1),
    }
}

/// `BOOL PostThreadMessage(DWORD, UINT, WPARAM, LPARAM)`.
fn post_thread(call: &mut ApiCall<'_>, _: bool) -> Result<u64> {
    let [thread, kind, wide, long] = message(call, 0)?;
    world_of(call);
    if thread != thread_of(call)? && !call.is_thread(thread) {
        call.set_last_error(INVALID_THREAD)?;
        return Ok(0);
    }
    post_to(call, thread, [0, kind, wide, long])
}

/// `void PostQuitMessage(int)`.
fn quit(call: &mut ApiCall<'_>) -> Result<u64> {
    let code = call.arg_u32(0)?;
    let thread = thread_of(call)?;
    world_of(call).windows.queues.quits.insert(thread, code);
    Ok(0)
}

/// `BOOL GetMessage(LPMSG, HWND, UINT first, UINT last)` waits for one, and `BOOL
/// PeekMessage(LPMSG, HWND, UINT, UINT, UINT flags)` does not.
fn next(call: &mut ApiCall<'_>, waits: bool) -> Result<u64> {
    let (to, of) = (call.arg(0)?, window(call, 1)?);
    let (first, last) = (call.arg_u32(2)?, call.arg_u32(3)?);
    let removes = waits || call.arg_u32(4)? & 1 != 0;
    call.woken();
    if of != 0 && of != NO_WINDOW && known(call, 1)?.is_none() {
        return Ok(if waits { u64::from(u32::MAX) } else { 0 });
    }
    let is_wanted = |window: u64, kind: u32| {
        (of == 0 || of == window || of == NO_WINDOW && window == 0)
            && ((first, last) == (0, 0) || (first..=last).contains(&kind))
    };
    let thread = thread_of(call)?;
    let found = loop {
        let now = call.engine().cpu.tsc;
        let queues = &mut world_of(call).windows.queues;
        if let Some(found) = queues.next(thread, now, removes, is_wanted) {
            break found;
        }
        if !waits {
            // Others can go on while the program asks.
            call.pause(0)?;
            return Ok(0);
        }
        let timers = queues.timers.iter().filter(|own| own.thread == thread);
        let timers = timers.filter(|own| is_wanted(own.window, TIMER));
        let due = timers.map(|own| own.due).min();
        if call.has_company() {
            return call.wait(For::Wake(thread), due.unwrap_or(u64::MAX), None);
        }
        let Some(due) = due else {
            return Err(call.fail("waits for a message, and nobody sends one"));
        };
        call.engine().cpu.tsc = due;
    };
    hooks::refuse(call, &[hooks::TAKEN])?;
    let mut record = Record::new(&call.teb_layout());
    record.pointers(&[found.window]);
    record.numbers(&[found.kind]);
    record.pointers(&[found.wide, found.long]);
    record.numbers(&[found.time, SCREEN[0] as u32 / 2, SCREEN[1] as u32 / 2]);
    probe_work::write(call.engine(), to, &record.bytes)?;
    Ok(u64::from(!waits || found.kind != QUIT))
}

/// `BOOL TranslateMessage(const MSG *)`: whether it is of a key.
fn translate(call: &mut ApiCall<'_>) -> Result<u64> {
    let at = call.arg(0)? + call.teb_layout().pointer_bytes();
    world_of(call);
    Ok((0x100..=0x105).contains(&call.read_u32(at)?).into())
}

/// `LRESULT DispatchMessage(const MSG *)`.
fn dispatch(call: &mut ApiCall<'_>, _: bool) -> Result<u64> {
    let at = call.arg(0)?;
    let width = call.teb_layout().pointer_bytes();
    let window = call.read_pointer(at)?;
    let kind = call.read_u32(at + width)?;
    let (wide, long) = (
        call.read_pointer(at + 2 * width)?,
        call.read_pointer(at + 3 * width)?,
    );
    let step = match kind {
        TIMER if long != 0 => {
            let now = clock::tick_count(call.engine()) as u32;
            Step::Function(long, [window, kind.into(), wide, now.into()])
        }
        _ => Step::Message([window, kind.into(), wide, long]),
    };
    tell(call, [step], End::Last)
}

/// Whether a message has a text.
fn has_text(kind: u32) -> bool {
    [windows::SET_TEXT, windows::GET_TEXT].contains(&kind)
}

/// Send a message to a window, and answer what its procedure returns.
fn send_to(call: &mut ApiCall<'_>, wide: bool, message: [u64; 4], end: End) -> Result<u64> {
    let thread = thread_of(call)?;
    let own = &world_of(call).windows.all[&message[0]];
    if own.procedure == 0 {
        return Ok(0);
    }
    if own.owner.1 != thread {
        return Err(call.fail("a message to a window of another thread is not modelled"));
    }
    if own.wide != wide && has_text(message[1] as u32) {
        return Err(call.fail("a text for a window of the other letters is not modelled"));
    }
    tell(call, [Step::Message(message)], end)
}

/// `LRESULT SendMessage(HWND, UINT, WPARAM, LPARAM)`.
fn send(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    let message = message(call, 0)?;
    if message[0] == EVERYONE {
        return Err(call.fail("a message for every window is not modelled"));
    }
    match known(call, 0)? {
        None => Ok(0),
        Some(_) => send_to(call, wide, message, End::Last),
    }
}

/// `LRESULT CallWindowProc(WNDPROC, HWND, UINT, WPARAM, LPARAM)`.
fn call_procedure(call: &mut ApiCall<'_>, _: bool) -> Result<u64> {
    let (function, message) = (call.arg(0)?, message(call, 1)?);
    tell(call, [Step::Function(function, message)], End::Last)
}

/// Write `text` where there is room for `room` letters, and say how many it has.
pub(super) fn copy(
    call: &mut ApiCall<'_>,
    text: &str,
    to: u64,
    room: u32,
    wide: bool,
) -> Result<u64> {
    let width = if wide { 2 } else { 1 };
    let mut bytes = encode(text, wide);
    let Some(most) = (room as usize).checked_sub(1) else {
        return Ok(0);
    };
    bytes.truncate(most * width);
    let length = bytes.len() / width;
    bytes.extend(&[0; 2][..width]);
    probe_work::write(call.engine(), to, &bytes)?;
    Ok(length as u64)
}

/// `LRESULT DefWindowProc(HWND, UINT, WPARAM, LPARAM)`.
fn default(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    let [_, kind, first, second] = message(call, 0)?;
    let Some(window) = known(call, 0)? else {
        return Ok(0);
    };
    match kind as u32 {
        kind @ (windows::NC_CREATE | windows::SET_TEXT) => {
            let mut at = second;
            if kind == windows::NC_CREATE {
                // The text's place in a `CREATESTRUCT`.
                let width = call.teb_layout().pointer_bytes();
                at = call.read_pointer(second + if width == 4 { 36 } else { 56 })?;
            }
            let text = if at == 0 {
                String::new()
            } else {
                text_at(call, at, wide)?
            };
            grow(call, text.len() as u64)?;
            let own = world_of(call).windows.all.get_mut(&window);
            own.expect("known").text = text;
            Ok(1)
        }
        windows::GET_TEXT => {
            let text = world_of(call).windows.all[&window].text.clone();
            copy(call, &text, second, first as u32, wide)
        }
        windows::GET_LENGTH => {
            let text = &world_of(call).windows.all[&window].text;
            Ok(text.encode_utf16().count() as u64)
        }
        CLOSE => windows::end(call, window, 0),
        SYSTEM_COMMAND if first & 0xFFF0 == SC_CLOSE => tell(
            call,
            [Step::Message([window, CLOSE.into(), 0, 0])],
            End::With(0),
        ),
        // The session may end, the window may open, the title may change its colour.
        0x11 | 0x13 | windows::NC_ACTIVATE => Ok(1),
        _ => Ok(0),
    }
}

/// `BOOL SetWindowText(HWND, LPCTSTR)`.
fn set_text(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    let text = call.arg(1)?;
    let Some(window) = known(call, 0)? else {
        return Ok(0);
    };
    let message = [window, windows::SET_TEXT.into(), 0, text];
    send_to(call, wide, message, End::Truth)
}

/// `int GetWindowText(HWND, LPTSTR, int)`, and `GetWindowTextLength(HWND)`.
fn get_text(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    let (to, room) = (call.arg(1)?, call.arg_u32(2)?);
    if room == 0 {
        return Ok(0);
    }
    probe_work::write(call.engine(), to, &[0; 2][..if wide { 2 } else { 1 }])?;
    let Some(window) = known(call, 0)? else {
        return Ok(0);
    };
    let own = &world_of(call).windows.all[&window];
    if own.procedure == 0 {
        let text = own.text.clone();
        return copy(call, &text, to, room, wide);
    }
    let message = [window, windows::GET_TEXT.into(), room.into(), to];
    send_to(call, wide, message, End::Last)
}

fn text_length(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    let Some(window) = known(call, 0)? else {
        return Ok(0);
    };
    let own = &world_of(call).windows.all[&window];
    if own.procedure == 0 {
        return Ok(own.text.len() as u64);
    }
    send_to(
        call,
        wide,
        [window, windows::GET_LENGTH.into(), 0, 0],
        End::Last,
    )
}

/// `UINT_PTR SetTimer(HWND, UINT_PTR, UINT, TIMERPROC)`.
fn set_timer(call: &mut ApiCall<'_>) -> Result<u64> {
    let (of, mut number) = (window(call, 0)?, call.arg(1)?);
    let (time, function) = (call.arg_u32(2)?, call.arg(3)?);
    if of != 0 && known(call, 0)?.is_none() {
        return Ok(0);
    }
    let thread = thread_of(call)?;
    let now = call.engine().cpu.tsc;
    grow(call, size_of::<Timer>() as u64)?;
    let queues = &mut world_of(call).windows.queues;
    let is_own = |own: &Timer| (own.window, own.number) == (of, number);
    let before = queues.timers.iter().position(is_own);
    if of == 0 && before.is_none() {
        queues.made += 1;
        number = 0x7FFF - queues.made;
    }
    if let Some(before) = before {
        queues.timers.remove(before);
    }
    let ticks = u64::from(time.max(SHORTEST)) * TICKS_PER_MILLISECOND;
    queues.timers.push_front(Timer {
        thread,
        window: of,
        number,
        function,
        ticks,
        due: now + ticks,
    });
    Ok(number.max(1))
}

/// `BOOL KillTimer(HWND, UINT_PTR)`.
fn end_timer(call: &mut ApiCall<'_>) -> Result<u64> {
    let (of, number) = (window(call, 0)?, call.arg(1)?);
    let timers = &mut world_of(call).windows.queues.timers;
    let is_own = |own: &Timer| (own.window, own.number) == (of, number);
    let at = timers.iter().position(is_own);
    if at.and_then(|at| timers.remove(at)).is_some() {
        return Ok(1);
    }
    call.set_last_error(if of == 0 { 0 } else { INVALID_WINDOW })?;
    Ok(0)
}

pub(super) const PAIRS: &[Row] = pairs! {
    "GetMessageA" "GetMessageW" 4 |call, _| next(call, true);
    "PeekMessageA" "PeekMessageW" 5 |call, _| next(call, false);
    "DispatchMessageA" "DispatchMessageW" 1 |call, wide| talk(call, wide, dispatch);
    "PostMessageA" "PostMessageW" 4 post;
    "PostThreadMessageA" "PostThreadMessageW" 4 post_thread;
    "SendMessageA" "SendMessageW" 4 |call, wide| talk(call, wide, send);
    "CallWindowProcA" "CallWindowProcW" 5 |call, wide| talk(call, wide, call_procedure);
    "DefWindowProcA" "DefWindowProcW" 4 |call, wide| talk(call, wide, default);
    "SetWindowTextA" "SetWindowTextW" 2 |call, wide| talk(call, wide, set_text);
    "GetWindowTextA" "GetWindowTextW" 3 |call, wide| talk(call, wide, get_text);
    "GetWindowTextLengthA" "GetWindowTextLengthW" 1 |call, wide| talk(call, wide, text_length);
};

pub(super) const ROWS: &[Row] = &[
    ("TranslateMessage", ShimAbi::stdcall(1), translate),
    ("PostQuitMessage", ShimAbi::stdcall(1), quit),
    ("SetTimer", ShimAbi::stdcall(4), set_timer),
    ("KillTimer", ShimAbi::stdcall(2), end_timer),
];
