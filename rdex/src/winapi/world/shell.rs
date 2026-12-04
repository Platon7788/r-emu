//! Where the folders of a user are, and what the arguments of a command line are.

use remu64::Result;

use super::{Row, allocate, encode, program, world_of};
use crate::winapi::record::Record;
use crate::winapi::units::{encoded, read};
use crate::winapi::{ApiCall, ShimAbi, probe_work};

const INVALID_ARGUMENT: u64 = 0x8007_0057;
const QUOTE: u16 = b'"' as u16;
const SLASH: u16 = b'\\' as u16;

/// The number of each folder (`CSIDL_…`), the start of its identifier
/// (`FOLDERID_…`), and its path.
#[rustfmt::skip]
const FOLDERS: &[(u32, u32, &str)] = &[
    (0x00, 0xB4BF_CC3A, r"C:\Users\User\Desktop"),
    (0x02, 0xA77F_5D77, r"C:\Users\User\AppData\Roaming\Microsoft\Windows\Start Menu\Programs"),
    (0x05, 0xFDD3_9AD0, r"C:\Users\User\Documents"),
    (0x07, 0xB97D_20BB, r"C:\Users\User\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup"),
    (0x0B, 0x625B_53C3, r"C:\Users\User\AppData\Roaming\Microsoft\Windows\Start Menu"),
    (0x10, 0xB4BF_CC3A, r"C:\Users\User\Desktop"),
    (0x18, 0x82A5_EA35, r"C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Startup"),
    (0x19, 0xC4AA_340D, r"C:\Users\Public\Desktop"),
    (0x1A, 0x3EB6_85DB, r"C:\Users\User\AppData\Roaming"),
    (0x1C, 0xF1B3_2785, r"C:\Users\User\AppData\Local"),
    (0x20, 0x352481E8, r"C:\Users\User\AppData\Local\Microsoft\Windows\INetCache"),
    (0x23, 0x62AB_5D82, r"C:\ProgramData"),
    (0x24, 0xF38B_F404, r"C:\Windows"),
    (0x25, 0x1AC1_4E77, r"C:\Windows\system32"),
    (0x26, 0x905E_63B6, r"C:\Program Files"),
    (0x28, 0x5E6C_858F, r"C:\Users\User"),
    (0x2A, 0x7C5A_40EF, r"C:\Program Files (x86)"),
    (0x2B, 0xF7F1_ED05, r"C:\Program Files\Common Files"),
];

fn folder(number: u32) -> Option<&'static str> {
    // The other bits say whether to make it.
    let mut all = FOLDERS.iter();
    Some(all.find(|own| own.0 == number & 0xFF)?.2)
}

/// Write the folder of `number` to `to`, if it is known.
fn tell(call: &mut ApiCall<'_>, number: u32, to: u64, wide: bool) -> Result<bool> {
    world_of(call);
    let Some(path) = folder(number) else {
        if number & 0xFF < 0x3E {
            return Err(call.fail(format!("the folder {number:#x} is not modelled")));
        }
        return Ok(false);
    };
    let bytes = encode(&format!("{path}\0"), wide);
    probe_work::write(call.engine(), to, &bytes)?;
    Ok(true)
}

/// `HRESULT SHGetFolderPath(HWND, int, HANDLE, DWORD, LPTSTR)`.
fn folder_path(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    let (number, to) = (call.arg_u32(1)?, call.arg(4)?);
    let told = tell(call, number, to, wide)?;
    Ok(if told { 0 } else { INVALID_ARGUMENT })
}

/// `BOOL SHGetSpecialFolderPath(HWND, LPTSTR, int, BOOL)`.
fn special_path(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    let (to, number) = (call.arg(1)?, call.arg_u32(2)?);
    Ok(tell(call, number, to, wide)?.into())
}

/// `HRESULT SHGetKnownFolderPath(REFKNOWNFOLDERID, DWORD, HANDLE, PWSTR *)`.
fn known_path(call: &mut ApiCall<'_>) -> Result<u64> {
    let (id, to) = (call.arg(0)?, call.arg(3)?);
    world_of(call);
    let id = call.read_u32(id)?;
    let Some((.., path)) = FOLDERS.iter().find(|own| own.1 == id) else {
        return Err(call.fail(format!("the folder {id:08X}-… is not modelled")));
    };
    let bytes = encode(&format!("{path}\0"), true);
    let (engine, state) = call.split();
    let at = allocate(engine, state, bytes.len() as u64)?;
    probe_work::write(call.engine(), at, &bytes)?;
    call.write_pointer(to, at)?;
    Ok(0)
}

/// The arguments in `line`.
fn arguments(line: &[u16]) -> Vec<Vec<u16>> {
    let ends = |unit: &u16| *unit <= u16::from(b' ');
    let space = |unit: &u16| [u16::from(b' '), u16::from(b'\t')].contains(unit);
    // The first is a path, in which nothing is special but quotes around it.
    let (first, mut rest) = match line {
        [QUOTE, rest @ ..] => {
            let end = rest.iter().position(|unit| *unit == QUOTE);
            let (first, rest) = rest.split_at(end.unwrap_or(rest.len()));
            (first, rest.get(1..).unwrap_or_default())
        }
        _ => line.split_at(line.iter().position(ends).unwrap_or(line.len())),
    };
    let mut all = vec![first.to_vec()];
    let trimmed = |rest: &[u16]| rest.iter().take_while(|unit| space(unit)).count();
    rest = &rest[trimmed(rest)..];
    if rest.is_empty() {
        return all;
    }
    let (mut own, mut slashes, mut quotes) = (Vec::new(), 0, 0);
    while let Some((unit, next)) = rest.split_first() {
        rest = next;
        match *unit {
            _ if space(unit) && quotes == 0 => {
                rest = &rest[trimmed(rest)..];
                slashes = 0;
                all.push(std::mem::take(&mut own));
                if rest.is_empty() {
                    return all;
                }
            }
            SLASH => {
                own.push(SLASH);
                slashes += 1;
            }
            QUOTE => {
                own.truncate(own.len() - slashes / 2 - slashes % 2);
                match slashes % 2 {
                    0 => quotes += 1,
                    _ => own.push(QUOTE),
                }
                slashes = 0;
                // Three in a row are one of the text.
                while let [QUOTE, next @ ..] = rest {
                    rest = next;
                    quotes += 1;
                    if quotes == 3 {
                        own.push(QUOTE);
                        quotes = 0;
                    }
                }
                if quotes == 2 {
                    quotes = 0;
                }
            }
            unit => {
                own.push(unit);
                slashes = 0;
            }
        }
    }
    all.push(own);
    all
}

/// `LPWSTR *CommandLineToArgvW(LPCWSTR, int *count)`.
fn split(call: &mut ApiCall<'_>) -> Result<u64> {
    let (line, count_to) = (call.arg(0)?, call.arg(1)?);
    let line = read(call, line, true)?;
    let all = match line.is_empty() {
        true => {
            world_of(call);
            vec![Vec::from_iter(program(call.state()).encode_utf16())]
        }
        false => arguments(&line),
    };
    let width = call.teb_layout().pointer_bytes();
    let table = width * (all.len() as u64 + 1);
    let size = all.iter().map(|own| 2 * own.len() as u64 + 2).sum::<u64>();
    let (engine, state) = call.split();
    let at = allocate(engine, state, table + size)?;
    let (mut places, mut texts) = (Vec::new(), Vec::new());
    for own in &all {
        places.push(at + table + texts.len() as u64);
        texts.extend(encoded(own, true));
        texts.extend([0; 2]);
    }
    places.push(0);
    let mut record = Record::new(&call.teb_layout());
    record.pointers(&places);
    record.bytes.extend(texts);
    probe_work::write(call.engine(), at, &record.bytes)?;
    call.write_u32(count_to, all.len() as u32)?;
    Ok(at)
}

/// It needs a world only to name the program.
pub(in crate::winapi) const HANDLERS: &[Row] =
    &[("CommandLineToArgvW", ShimAbi::stdcall(2), split)];

pub(super) const PAIRS: &[Row] = pairs! {
    "SHGetFolderPathA" "SHGetFolderPathW" 5 folder_path;
    "SHGetSpecialFolderPathA" "SHGetSpecialFolderPathW" 4 special_path;
};

pub(super) const ROWS: &[Row] = &[("SHGetKnownFolderPath", ShimAbi::stdcall(4), known_path)];
