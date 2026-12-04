//! Texts with numbers, for this program and for the session.

use std::collections::BTreeMap;

use remu64::Result;

use super::{Row, encode, grow, text_at, world_of};
use crate::winapi::{ApiCall, ShimAbi, probe_work};

const FILE_NOT_FOUND: u32 = 2;
const INVALID_HANDLE: u32 = 6;
/// Smaller ones are numbers.
const FIRST: u16 = 0xC000;

/// Each with how often it was added. The last are formats and messages.
#[derive(Clone, Default)]
pub(super) struct Atoms([BTreeMap<u16, (String, u32)>; 3]);

/// What argument 0 names: a number, or a text.
fn named(call: &mut ApiCall<'_>, wide: bool) -> Result<std::result::Result<u16, String>> {
    let at = call.arg(0)?;
    if let Ok(number) = u16::try_from(at) {
        return Ok(Ok(number));
    }
    let text = text_at(call, at, wide)?;
    let number = text.strip_prefix('#').and_then(|text| text.parse().ok());
    Ok(number.ok_or(text))
}

/// `ATOM GlobalAddAtom(LPCTSTR)`, and `AddAtom`.
fn add(call: &mut ApiCall<'_>, wide: bool, table: usize) -> Result<u64> {
    let text = match named(call, wide)? {
        Ok(number) => return Ok(number.into()),
        Err(text) => text,
    };
    number_of(call, text, table)
}

/// The number of `text`, which is new if it had none.
pub(super) fn number_of(call: &mut ApiCall<'_>, text: String, table: usize) -> Result<u64> {
    grow(call, text.len() as u64)?;
    let all = &mut world_of(call).atoms.0[table];
    for (atom, (own, count)) in all.iter_mut() {
        if own.eq_ignore_ascii_case(&text) {
            *count += 1;
            return Ok((*atom).into());
        }
    }
    let Some(atom) = (FIRST..=u16::MAX).find(|atom| !all.contains_key(atom)) else {
        return Err(call.fail("there is no number left"));
    };
    all.insert(atom, (text, 1));
    Ok(atom.into())
}

/// `ATOM GlobalFindAtom(LPCTSTR)`, and `FindAtom`.
fn find(call: &mut ApiCall<'_>, wide: bool, table: usize) -> Result<u64> {
    let text = match named(call, wide)? {
        Ok(number) => return Ok(number.into()),
        Err(text) => text,
    };
    let mut all = world_of(call).atoms.0[table].iter();
    let found = all.find(|own| own.1.0.eq_ignore_ascii_case(&text));
    if let Some((atom, _)) = found {
        return Ok((*atom).into());
    }
    call.set_last_error(FILE_NOT_FOUND)?;
    Ok(0)
}

/// `ATOM GlobalDeleteAtom(ATOM)`, and `DeleteAtom`.
fn delete(call: &mut ApiCall<'_>, table: usize) -> Result<u64> {
    let atom = call.arg_u32(0)? as u16;
    let all = &mut world_of(call).atoms.0[table];
    if atom < FIRST {
        return Ok(0);
    }
    let Some((_, count)) = all.get_mut(&atom) else {
        call.set_last_error(INVALID_HANDLE)?;
        return Ok(atom.into());
    };
    *count -= 1;
    if *count == 0 {
        all.remove(&atom);
    }
    Ok(0)
}

/// `UINT GlobalGetAtomName(ATOM, LPTSTR, int)`, and `GetAtomName`.
fn name(call: &mut ApiCall<'_>, wide: bool, table: usize) -> Result<u64> {
    let (atom, to) = (call.arg_u32(0)? as u16, call.arg(1)?);
    let room = call.arg_u32(2)? as usize;
    let all = &world_of(call).atoms.0[table];
    let name = match all.get(&atom) {
        Some((name, _)) => name.clone(),
        None if atom < FIRST && atom != 0 => format!("#{atom}"),
        None => {
            call.set_last_error(INVALID_HANDLE)?;
            return Ok(0);
        }
    };
    if room <= name.len() {
        return Err(call.fail("a buffer too small for the name is not modelled"));
    }
    let bytes = encode(&format!("{name}\0"), wide);
    probe_work::write(call.engine(), to, &bytes)?;
    Ok(name.len() as u64)
}

pub(super) const PAIRS: &[Row] = pairs! {
    "AddAtomA" "AddAtomW" 1 |call, wide| add(call, wide, 0);
    "FindAtomA" "FindAtomW" 1 |call, wide| find(call, wide, 0);
    "GetAtomNameA" "GetAtomNameW" 3 |call, wide| name(call, wide, 0);
    "GlobalAddAtomA" "GlobalAddAtomW" 1 |call, wide| add(call, wide, 1);
    "GlobalFindAtomA" "GlobalFindAtomW" 1 |call, wide| find(call, wide, 1);
    "GlobalGetAtomNameA" "GlobalGetAtomNameW" 3 |call, wide| name(call, wide, 1);
};

pub(super) const ROWS: &[Row] = &[
    ("DeleteAtom", ShimAbi::stdcall(1), |call| delete(call, 0)),
    ("GlobalDeleteAtom", ShimAbi::stdcall(1), |call| {
        delete(call, 1)
    }),
];
