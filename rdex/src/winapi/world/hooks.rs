//! Programs that listen to the keyboard, the mouse and the messages of others, and that
//! press keys themselves.

use remu64::Result;

use super::disk::answer;
use super::tree::{Done, Failure};
use super::windows::thread_of;
use super::{Row, grow, world_of};
use crate::winapi::{ApiCall, ShimAbi};

const INVALID_HANDLE: u32 = 6;
const INVALID_PARAMETER: u32 = 87;
const INVALID_HOOK: u32 = 1404;
const INVALID_KIND: u32 = 1426;
const INVALID_FUNCTION: u32 = 1427;
const NEEDS_MODULE: u32 = 1428;
const ONLY_FOR_ALL: u32 = 1429;

const KEYBOARD: i32 = 2;
/// `WH_GETMESSAGE`.
pub(super) const TAKEN: i32 = 3;
const MOUSE: i32 = 7;
const KEYBOARD_EARLY: i32 = 13;
const MOUSE_EARLY: i32 = 14;
/// `WH_CALLWNDPROC`, `WH_CBT`, `WH_CALLWNDPROCRET`.
pub(super) const TOLD: [i32; 3] = [4, 5, 12];
const FIRST: u64 = 0x5_0001;

#[derive(Clone)]
struct Hook {
    handle: u64,
    kind: i32,
    /// 0 for all.
    thread: u64,
}

#[derive(Clone, Default)]
pub(super) struct Hooks {
    all: Vec<Hook>,
    made: u64,
}

/// End the run when a hook of `kinds` is to be called in this thread.
pub(super) fn refuse(call: &mut ApiCall<'_>, kinds: &[i32]) -> Result<()> {
    let thread = thread_of(call)?;
    let mut all = world_of(call).hooks.all.iter();
    let is_called = |own: &&Hook| kinds.contains(&own.kind) && [0, thread].contains(&own.thread);
    match all.find(is_called).map(|own| own.kind) {
        None => Ok(()),
        Some(kind) => Err(call.fail(format!("calling a hook of kind {kind} is not modelled"))),
    }
}

/// `HHOOK SetWindowsHookEx(int, HOOKPROC, HINSTANCE, DWORD thread)`.
fn set(call: &mut ApiCall<'_>, _: bool) -> Result<u64> {
    answer(call, 0, |call| {
        let (kind, function) = (call.arg_u32(0)? as i32, call.arg(1)?);
        let (module, thread) = (call.arg(2)?, u64::from(call.arg_u32(3)?));
        if !(-1..=14).contains(&kind) {
            return Err(Failure::Code(INVALID_KIND));
        }
        if function == 0 {
            return Err(Failure::Code(INVALID_FUNCTION));
        }
        if thread != 0 {
            if matches!(kind, 0 | 1 | 6 | KEYBOARD_EARLY | MOUSE_EARLY) {
                return Err(Failure::Code(ONLY_FOR_ALL));
            }
            let known = thread == thread_of(call)? || call.is_thread(thread);
            if !known && !world_of(call).windows.has_thread(thread) {
                return Err(Failure::Code(INVALID_PARAMETER));
            }
        } else if !matches!(kind, KEYBOARD_EARLY | MOUSE_EARLY) {
            // Others have no such module unless it is a library.
            let program = call.state().modules.first().map(|own| own.base_address);
            if module == 0 || Some(module) == program {
                return Err(Failure::Code(NEEDS_MODULE));
            }
        }
        grow(call, size_of::<Hook>() as u64)?;
        let hooks = &mut world_of(call).hooks;
        let handle = FIRST + 2 * hooks.made;
        hooks.made += 1;
        hooks.all.push(Hook {
            handle,
            kind,
            thread,
        });
        Ok(handle)
    })
}

/// `BOOL UnhookWindowsHookEx(HHOOK)`.
fn end(call: &mut ApiCall<'_>) -> Result<u64> {
    answer(call, 0, |call| {
        let handle = call.arg(0)?;
        let all = &mut world_of(call).hooks.all;
        let at = all.iter().position(|own| own.handle == handle);
        all.remove(at.ok_or(Failure::Code(INVALID_HOOK))?);
        Ok(1)
    })
}

/// What is pressed goes to the window in front, which is not the program's as a rule.
fn press(call: &mut ApiCall<'_>) -> Result<()> {
    refuse(call, &[KEYBOARD, MOUSE, KEYBOARD_EARLY, MOUSE_EARLY])?;
    if world_of(call).windows.active != 0 {
        return Err(call.fail("pressing keys for a window of its own is not modelled"));
    }
    Ok(())
}

/// `UINT SendInput(UINT, LPINPUT, int size)`.
fn send(call: &mut ApiCall<'_>) -> Result<u64> {
    answer(call, 0, |call| {
        let (count, size) = (call.arg_u32(0)?, call.arg_u32(2)?);
        let is_wide = call.teb_layout().pointer_bytes() == 8;
        if count == 0 || size != if is_wide { 40 } else { 28 } {
            return Err(Failure::Code(INVALID_PARAMETER));
        }
        press(call)?;
        Ok(count.into())
    })
}

/// `BOOL RegisterRawInputDevices(PCRAWINPUTDEVICE, UINT, UINT size)`.
fn listen(call: &mut ApiCall<'_>) -> Result<u64> {
    answer(call, 0, |call| {
        let (devices, count, size) = (call.arg(0)?, call.arg_u32(1)?, call.arg_u32(2)?);
        world_of(call);
        let width = call.teb_layout().pointer_bytes();
        if count == 0 || u64::from(size) != 8 + width {
            return Err(Failure::Code(INVALID_PARAMETER));
        }
        for at in (0..u64::from(count)).map(|n| devices + n * u64::from(size)) {
            let flags = call.read_u32(at + 4)?;
            let window = call.read_pointer(at + 8)?;
            // Listening in the background needs a window, and ending it none.
            if flags & 0x1100 != 0 && window == 0 || flags & 1 != 0 && window != 0 {
                return Err(Failure::Code(INVALID_PARAMETER));
            }
        }
        Ok(1)
    })
}

/// `UINT GetRawInputData(HRAWINPUT, …)`: there is none.
fn no_input(call: &mut ApiCall<'_>) -> Result<u64> {
    let none = |_: &mut ApiCall<'_>| -> Done<u64> { Err(Failure::Code(INVALID_HANDLE)) };
    answer(call, u32::MAX.into(), none)
}

pub(super) const PAIRS: &[Row] = pairs! {
    "SetWindowsHookExA" "SetWindowsHookExW" 4 set;
};

pub(super) const ROWS: &[Row] = &[
    ("UnhookWindowsHookEx", ShimAbi::stdcall(1), end),
    // There is no other.
    ("CallNextHookEx", ShimAbi::stdcall(4), |call| {
        world_of(call);
        Ok(0)
    }),
    ("SendInput", ShimAbi::stdcall(3), send),
    ("keybd_event", ShimAbi::stdcall(4), |call| {
        press(call)?;
        Ok(0)
    }),
    ("mouse_event", ShimAbi::stdcall(5), |call| {
        press(call)?;
        Ok(0)
    }),
    ("BlockInput", ShimAbi::stdcall(1), |call| {
        world_of(call);
        Ok(1)
    }),
    ("RegisterRawInputDevices", ShimAbi::stdcall(3), listen),
    ("GetRawInputData", ShimAbi::stdcall(5), no_input),
];
