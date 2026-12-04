//! The languages a thread wants its texts in. The machine speaks English.

use std::collections::BTreeMap;

use remu64::Result;

use super::disk::answer;
use super::tree::{Done, Failure};
use super::{ApiCall, Row, ShimAbi, probe_work, world_of};

const INVALID_PARAMETER: u32 = 87;
const INSUFFICIENT_BUFFER: u32 = 122;

const BY_ID: u32 = 4;
const BY_NAME: u32 = 8;
const WITH_NEUTRAL: u32 = 0x10;
const WITH_USER: u32 = 0x20;
const ONLY_THREAD: u32 = 0x40;
/// A program asks for texts a console can show: all can be.
const CONSOLE_FILTERS: u32 = 0x100 | 0x200;

const AMERICAN: u32 = 0x409;
const ENGLISH: u32 = 9;

/// The wanted languages of each thread, by its TEB.
pub(super) type Wanted = BTreeMap<u64, Vec<u32>>;

fn known(call: &ApiCall<'_>, name: &str) -> Done<u32> {
    let is = |other: &str| name.eq_ignore_ascii_case(other);
    match () {
        _ if is("en-US") || is("0409") => Ok(AMERICAN),
        _ if is("en") || is("0009") => Ok(ENGLISH),
        _ => Err(call
            .fail(format!("the language {name:?} is not modelled"))
            .into()),
    }
}

/// `BOOL SetThreadPreferredUILanguages(DWORD, PCZZWSTR, PULONG)`.
fn set(call: &mut ApiCall<'_>) -> Result<u64> {
    answer(call, 0, |call| {
        let (flags, mut from, count) = (call.arg_u32(0)?, call.arg(1)?, call.arg(2)?);
        let thread = call.teb();
        if flags & CONSOLE_FILTERS != 0 {
            return Ok(1);
        }
        let mut wanted = Vec::new();
        while from != 0 {
            let name = call.read_wide_string(from)?;
            if name.is_empty() {
                break;
            }
            from += 2 * (name.encode_utf16().count() as u64 + 1);
            let language = known(call, &name)?;
            if !wanted.contains(&language) {
                wanted.push(language);
            }
        }
        if call.arg(1)? != 0 && count != 0 {
            call.write_u32(count, wanted.len() as u32)?;
        }
        world_of(call).ui_languages.insert(thread, wanted);
        Ok(1)
    })
}

/// `BOOL GetThreadPreferredUILanguages(DWORD, PULONG count, PZZWSTR, PULONG size)`.
fn get(call: &mut ApiCall<'_>) -> Result<u64> {
    answer(call, 0, |call| {
        let (flags, count) = (call.arg_u32(0)?, call.arg(1)?);
        let (to, size) = (call.arg(2)?, call.arg(3)?);
        let merges = flags & (WITH_NEUTRAL | WITH_USER);
        if flags & (BY_ID | BY_NAME) == BY_ID | BY_NAME || flags & ONLY_THREAD != 0 && merges != 0 {
            return Err(Failure::Code(INVALID_PARAMETER));
        }
        let thread = call.teb();
        let mut all = world_of(call).ui_languages.get(&thread).cloned();
        let all = all.get_or_insert_default();
        if flags & ONLY_THREAD == 0 {
            for language in [AMERICAN, ENGLISH] {
                if !all.contains(&language) {
                    all.push(language);
                }
            }
        }
        let name = |language: &u32| match (flags & BY_ID != 0, *language) {
            (true, number) => format!("{number:04x}\0"),
            (_, AMERICAN) => "en-US\0".to_string(),
            _ => "en\0".to_string(),
        };
        let mut text: String = all.iter().map(name).collect();
        text.push_str(if all.is_empty() { "\0\0" } else { "\0" });
        let bytes = Vec::from_iter(text.encode_utf16().flat_map(u16::to_le_bytes));
        let length = text.len() as u32;
        let room = call.read_u32(size)?;
        call.write_u32(size, length)?;
        if to != 0 && room < length {
            return Err(Failure::Code(INSUFFICIENT_BUFFER));
        }
        call.write_u32(count, all.len() as u32)?;
        if to != 0 {
            probe_work::write(call.engine(), to, &bytes)?;
        }
        Ok(1)
    })
}

pub(super) const ROWS: &[Row] = &[
    ("SetThreadPreferredUILanguages", ShimAbi::stdcall(3), set),
    ("GetThreadPreferredUILanguages", ShimAbi::stdcall(4), get),
];
