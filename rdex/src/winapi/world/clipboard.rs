//! The clipboard of a simulated world.

use remu64::Result;

use super::disk::answer;
use super::tree::{Done, Failure};
use super::windows::{INVALID_WINDOW, known, window};
use super::{Row, encode, grow, messages, world_of};
use crate::winapi::{ApiCall, ShimAbi, movable, probe_work};

const INVALID_PARAMETER: u32 = 87;
const NOT_FOUND: u32 = 1168;
const NOT_OPEN: u32 = 1418;

/// `CF_TEXT`, `CF_OEMTEXT`, `CF_UNICODETEXT`, `CF_LOCALE`.
const TEXT: u32 = 1;
const OEM: u32 = 7;
const WIDE: u32 = 13;
const LOCALE: u32 = 16;
/// `WM_CLIPBOARDUPDATE`.
const UPDATED: u64 = 0x31D;

#[derive(Clone, Default)]
pub(super) struct Clipboard {
    open: bool,
    opener: u64,
    owner: u64,
    /// What is on it, and the memory it is in; 0 for what Windows makes when it is asked.
    formats: Vec<(u32, u64)>,
    text: String,
    /// Whether the program changed it, ever and since it was opened.
    changed: [bool; 2],
    changes: u64,
    listeners: Vec<u64>,
}

impl Clipboard {
    #[cfg(feature = "emulate")]
    pub fn new(text: Option<String>) -> Self {
        let mut own = Self::default();
        if let Some(text) = text {
            (own.text, own.changes) = (text, 1);
            own.formats.push((WIDE, 0));
            own.complete();
        }
        own
    }

    /// The text that the program left there.
    #[cfg(feature = "emulate")]
    pub fn left(self) -> Option<String> {
        self.changed[0].then_some(self.text)
    }

    /// A text is there in every form.
    fn complete(&mut self) {
        let is_text = |own: &&(u32, u64)| [TEXT, OEM, WIDE].contains(&own.0);
        let Some((first, _)) = self.formats.iter().find(is_text) else {
            return;
        };
        let forms = match *first {
            TEXT => [LOCALE, OEM, WIDE],
            OEM => [LOCALE, TEXT, WIDE],
            _ => [LOCALE, TEXT, OEM],
        };
        for form in forms {
            if !self.formats.iter().any(|own| own.0 == form) {
                self.formats.push((form, 0));
            }
        }
    }
}

fn clipboard<'a>(call: &'a mut ApiCall<'_>) -> &'a mut Clipboard {
    &mut world_of(call).clipboard
}

fn opened<'a>(call: &'a mut ApiCall<'_>) -> Done<&'a mut Clipboard> {
    let own = clipboard(call);
    if own.open {
        return Ok(own);
    }
    Err(Failure::Code(NOT_OPEN))
}

/// `BOOL OpenClipboard(HWND)`.
fn open(call: &mut ApiCall<'_>) -> Result<u64> {
    let window = window(call, 0)?;
    if window != 0 && known(call, 0)?.is_none() {
        return Ok(0);
    }
    let own = clipboard(call);
    (own.open, own.opener) = (true, window);
    Ok(1)
}

/// `BOOL CloseClipboard(void)`.
fn close(call: &mut ApiCall<'_>) -> Result<u64> {
    answer(call, 0, |call| {
        let own = opened(call)?;
        own.open = false;
        own.complete();
        if std::mem::take(&mut own.changed[1]) {
            for window in own.listeners.clone() {
                messages::post_to_window(call, [window, UPDATED, 0, 0])?;
            }
        }
        Ok(1)
    })
}

/// `BOOL EmptyClipboard(void)`.
fn empty(call: &mut ApiCall<'_>) -> Result<u64> {
    answer(call, 0, |call| {
        let own = opened(call)?;
        own.owner = own.opener;
        own.formats.clear();
        own.text.clear();
        own.changed = [true; 2];
        own.changes += 1;
        Ok(1)
    })
}

/// `HANDLE SetClipboardData(UINT format, HANDLE)`.
fn set(call: &mut ApiCall<'_>) -> Result<u64> {
    answer(call, 0, |call| {
        let (format, data) = (call.arg_u32(0)?, call.arg(1)?);
        opened(call)?;
        if format == 0 {
            return Err(Failure::Code(NOT_OPEN));
        }
        if data == 0 {
            let what =
                "what a program gives to the clipboard only when it is asked is not modelled";
            return Err(call.fail(what).into());
        }
        let at = movable::block(call, data).unwrap_or(data);
        let text = match format {
            TEXT | OEM => Some(call.read_c_string(at)?),
            WIDE => Some(call.read_wide_string(at)?),
            _ => None,
        };
        grow(call, 16 + text.as_ref().map_or(0, String::len) as u64)?;
        let own = clipboard(call);
        own.formats.retain(|(known, _)| *known != format);
        own.formats.push((format, data));
        if let Some(text) = text {
            own.text = text;
        }
        own.changed = [true; 2];
        own.changes += 1;
        Ok(data)
    })
}

/// `HANDLE GetClipboardData(UINT format)`.
fn get(call: &mut ApiCall<'_>) -> Result<u64> {
    answer(call, 0, |call| {
        let format = call.arg_u32(0)?;
        let own = opened(call)?;
        let at = own.formats.iter().position(|(known, _)| *known == format);
        let at = at.ok_or(Failure::Code(NOT_FOUND))?;
        if own.formats[at].1 != 0 {
            return Ok(own.formats[at].1);
        }
        if format != WIDE && format != LOCALE && !own.text.is_ascii() {
            let what = "a text of other letters in the narrow form is not modelled";
            return Err(call.fail(what).into());
        }
        let bytes = match format {
            LOCALE => 0x409u32.to_le_bytes().to_vec(),
            _ => encode(&format!("{}\0", own.text), format == WIDE),
        };
        let handle = movable::allocate(call, 0, bytes.len() as u64)?;
        let Some(to) = movable::block(call, handle).filter(|_| handle != 0) else {
            return Ok(0);
        };
        probe_work::write(call.engine(), to, &bytes)?;
        clipboard(call).formats[at].1 = handle;
        Ok(handle)
    })
}

/// `UINT EnumClipboardFormats(UINT last)`.
fn next(call: &mut ApiCall<'_>) -> Result<u64> {
    answer(call, 0, |call| {
        let last = call.arg_u32(0)?;
        let mut formats = opened(call)?.formats.iter().map(|own| own.0);
        if last != 0 {
            formats.find(|own| *own == last);
        }
        let found = formats.next().unwrap_or(0);
        if found == 0 {
            call.set_last_error(0)?;
        }
        Ok(found.into())
    })
}

/// `BOOL IsClipboardFormatAvailable(UINT)`.
fn has(call: &mut ApiCall<'_>) -> Result<u64> {
    let format = call.arg_u32(0)?;
    let mut formats = clipboard(call).formats.iter();
    Ok(formats.any(|own| own.0 == format).into())
}

/// `BOOL AddClipboardFormatListener(HWND)`, and `RemoveClipboardFormatListener`.
fn listen(call: &mut ApiCall<'_>, adds: bool) -> Result<u64> {
    answer(call, 0, |call| {
        let window = known(call, 0)?.ok_or(Failure::Code(INVALID_WINDOW))?;
        grow(call, 8)?;
        let listeners = &mut clipboard(call).listeners;
        if listeners.contains(&window) == adds {
            return Err(Failure::Code(INVALID_PARAMETER));
        }
        match adds {
            true => listeners.push(window),
            false => listeners.retain(|own| *own != window),
        }
        Ok(1)
    })
}

#[rustfmt::skip]
pub(super) const ROWS: &[Row] = &[
    ("OpenClipboard", ShimAbi::stdcall(1), open),
    ("CloseClipboard", ShimAbi::stdcall(0), close),
    ("EmptyClipboard", ShimAbi::stdcall(0), empty),
    ("SetClipboardData", ShimAbi::stdcall(2), set),
    ("GetClipboardData", ShimAbi::stdcall(1), get),
    ("EnumClipboardFormats", ShimAbi::stdcall(1), next),
    ("IsClipboardFormatAvailable", ShimAbi::stdcall(1), has),
    ("CountClipboardFormats", ShimAbi::stdcall(0), |call| Ok(clipboard(call).formats.len() as u64)),
    ("GetClipboardOwner", ShimAbi::stdcall(0), |call| Ok(clipboard(call).owner)),
    ("GetClipboardSequenceNumber", ShimAbi::stdcall(0), |call| Ok(clipboard(call).changes)),
    ("AddClipboardFormatListener", ShimAbi::stdcall(1), |call| listen(call, true)),
    ("RemoveClipboardFormatListener", ShimAbi::stdcall(1), |call| listen(call, false)),
];
