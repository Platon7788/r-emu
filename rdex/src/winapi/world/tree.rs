//! What the files and the registry of a simulated world share: names in folders,
//! and how a call fails.

use std::collections::BTreeMap;
use std::ops::Bound;

use remu64::{EmulatorError, Result};

use super::{ApiCall, probe_work};
use crate::winapi::text::letters::upper;

const SEPARATOR: u16 = b'\\' as u16;

/// What is at every path, which is in upper case.
pub(super) type Paths = BTreeMap<Vec<u16>, usize>;

/// Why a call did not do what it was asked: its error, or the run's end.
pub(super) enum Failure {
    Code(u32),
    Stop(EmulatorError),
}

impl From<EmulatorError> for Failure {
    fn from(error: EmulatorError) -> Self {
        Failure::Stop(error)
    }
}

pub(super) type Done<T> = std::result::Result<T, Failure>;

/// Run `body`; its failure is the last error and the answer `otherwise`.
pub(super) fn plainly(
    call: &mut ApiCall<'_>,
    otherwise: u64,
    body: impl FnOnce(&mut ApiCall<'_>) -> Done<u64>,
) -> Result<u64> {
    match body(call) {
        Ok(value) => Ok(value),
        Err(Failure::Code(code)) => {
            call.set_last_error(code)?;
            Ok(otherwise)
        }
        Err(Failure::Stop(error)) => Err(error),
    }
}

pub(super) fn key(path: &str) -> Vec<u16> {
    path.encode_utf16().map(upper).collect()
}

/// What the paths in a folder start with.
pub(super) fn inside(folder: &[u16]) -> Vec<u16> {
    let mut start = folder.to_vec();
    start.push(SEPARATOR);
    start
}

pub(super) fn last_part(path: &str) -> &str {
    path.rsplit('\\').next().unwrap_or_default()
}

/// The folder a path is in.
pub(super) fn folder_of(key: &[u16]) -> Option<&[u16]> {
    let end = key.iter().rposition(|&unit| unit == SEPARATOR)?;
    Some(&key[..end])
}

/// The first path in `folder` after `last`.
pub(super) fn next_in<'a>(
    paths: &'a Paths,
    folder: &[u16],
    last: &[u16],
) -> Result<Option<(&'a Vec<u16>, usize)>> {
    let start = inside(folder);
    let mut from = Bound::Excluded(last.to_vec());
    loop {
        probe_work::access(1)?;
        let from_here = (from.as_ref().map(Vec::as_slice), Bound::Unbounded);
        let Some((path, &node)) = paths.range::<[u16], _>(from_here).next() else {
            return Ok(None);
        };
        let Some(rest) = path.strip_prefix(&start[..]) else {
            return Ok(None);
        };
        let Some(end) = rest.iter().position(|&unit| unit == SEPARATOR) else {
            return Ok(Some((path, node)));
        };
        // It is in a folder of this one: go past everything there.
        let mut past = path[..start.len() + end].to_vec();
        past.push(SEPARATOR + 1);
        from = Bound::Included(past);
    }
}

/// A handle to a new object of this kind, and the object.
pub(super) fn issue(call: &mut ApiCall<'_>, kind: &str) -> Done<(u64, u32)> {
    let issued = call.state_mut().objects.issue_foreign(kind);
    issued.ok_or_else(|| call.fail("the handle table is full").into())
}
