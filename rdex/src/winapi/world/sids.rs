//! Identifiers of users and groups, and lists of who may do what. They are only memory,
//! so they need no simulated world.

use remu64::Result;

use super::tree::{Done, Failure, plainly};
use super::{Row, allocate, place, text};
use crate::winapi::record::Record;
use crate::winapi::{ApiCall, ShimAbi, probe_work};

const INVALID_PARAMETER: u32 = 87;
const INSUFFICIENT_BUFFER: u32 = 122;
const UNKNOWN_REVISION: u32 = 1305;
const INVALID_ACL: u32 = 1336;
const INVALID_SID: u32 = 1337;
const INVALID_DESCRIPTOR: u32 = 1338;
const ALLOTTED_SPACE_EXCEEDED: u32 = 1344;

const MOST_PARTS: u8 = 15;
const SELF_RELATIVE: u16 = 0x8000;

/// A `SID`: who grants, and the parts after that.
pub(super) type Sid = (u64, Vec<u32>);

/// The well-known identifiers, by the number of the first of each row.
const WELL_KNOWN: &[(u32, u64, &[&[u32]])] = &[
    (0, 0, &[&[0]]),
    (1, 1, &[&[0]]),
    (2, 2, &[&[0]]),
    (3, 3, &[&[0], &[1], &[2], &[3]]),
    (7, 5, &[&[], &[1], &[2], &[3], &[4], &[6], &[7], &[8], &[9]]),
    (16, 5, &[&[10], &[11], &[12], &[13], &[14]]),
    (22, 5, &[&[18], &[19], &[20], &[32]]),
    (26, 5, &[&[32, 544], &[32, 545], &[32, 546], &[32, 547]]),
    (30, 5, &[&[32, 548], &[32, 549], &[32, 550], &[32, 551]]),
    (34, 5, &[&[32, 552], &[32, 554], &[32, 555], &[32, 556]]),
    (51, 5, &[&[64, 10], &[64, 21], &[64, 14], &[15], &[1000]]),
    (56, 5, &[&[32, 557], &[32, 558], &[32, 559]]),
    (65, 16, &[&[0], &[4096], &[8192], &[12288], &[16384]]),
    (71, 3, &[&[4]]),
    (84, 15, &[&[2, 1]]),
];

/// The names a text has for some of them.
const SHORT: [(&str, u32); 32] = [
    ("AC", 84),
    ("AN", 13),
    ("AO", 30),
    ("AU", 17),
    ("BA", 26),
    ("BG", 28),
    ("BO", 33),
    ("BU", 27),
    ("CG", 4),
    ("CO", 3),
    ("ED", 15),
    ("HI", 68),
    ("IU", 11),
    ("LS", 23),
    ("LW", 66),
    ("ME", 67),
    ("NO", 37),
    ("NS", 24),
    ("NU", 9),
    ("OW", 71),
    ("PO", 32),
    ("PS", 16),
    ("PU", 29),
    ("RC", 18),
    ("RD", 36),
    ("RE", 34),
    ("RU", 35),
    ("SI", 69),
    ("SO", 31),
    ("SU", 12),
    ("SY", 22),
    ("WD", 1),
];

fn well_known(number: u32) -> Option<Sid> {
    let own = WELL_KNOWN.iter().rev().find(|row| row.0 <= number)?;
    let parts = own.2.get((number - own.0) as usize)?;
    Some((own.1, parts.to_vec()))
}

pub(super) fn bytes_of((grants, parts): &Sid) -> Vec<u8> {
    let mut bytes = vec![1, parts.len() as u8];
    bytes.extend(&grants.to_be_bytes()[2..]);
    bytes.extend(parts.iter().flat_map(|part| part.to_le_bytes()));
    bytes
}

/// The identifier at `at`, if there is one.
fn read(call: &ApiCall<'_>, at: u64) -> Result<Option<Sid>> {
    let mut head = [0; 8];
    if at == 0 {
        return Ok(None);
    }
    probe_work::read(call.engine_ref(), at, &mut head)?;
    if head[0] & 0xF != 1 || head[1] > MOST_PARTS {
        return Ok(None);
    }
    let mut parts = [0; 4 * MOST_PARTS as usize];
    let parts = &mut parts[..4 * usize::from(head[1])];
    probe_work::read(call.engine_ref(), at + 8, parts)?;
    let parts = parts.as_chunks::<4>().0.iter();
    let parts = parts.map(|part| u32::from_le_bytes(*part)).collect();
    let grants = head[2..].iter();
    let grants = grants.fold(0, |all, byte| all << 8 | u64::from(*byte));
    Ok(Some((grants, parts)))
}

pub(super) fn sid_at(call: &ApiCall<'_>, at: u64) -> Done<Sid> {
    read(call, at)?.ok_or(Failure::Code(INVALID_SID))
}

pub(super) fn written((grants, parts): &Sid) -> String {
    let mut text = match *grants {
        small if small <= u32::MAX.into() => format!("S-1-{small}"),
        big => format!("S-1-{big:#x}"),
    };
    for part in parts {
        text += &format!("-{part}");
    }
    text
}

/// The identifier a text means. A number that is too large is the largest.
pub(super) fn parsed(text: &str) -> Option<Sid> {
    let short = SHORT.iter().find(|(name, _)| text == *name);
    if let Some((_, number)) = short {
        return well_known(*number);
    }
    let number = |text: &str| match text.strip_prefix("0x") {
        Some(text) => u64::from_str_radix(text, 16).ok(),
        None => text.parse().ok(),
    };
    let text = text.strip_prefix("S-1-").or(text.strip_prefix("s-1-"))?;
    let mut numbers = text.split('-').map(number);
    let grants = numbers.next()??;
    let parts = numbers.map(|part| Some(u32::try_from(part?).unwrap_or(u32::MAX)));
    let parts = parts.collect::<Option<Vec<u32>>>()?;
    let fits = (1..=usize::from(MOST_PARTS)).contains(&parts.len());
    fits.then_some((grants, parts))
}

/// Give a program memory of its own with `bytes` in it.
pub(super) fn keep(call: &mut ApiCall<'_>, bytes: &[u8], to: u64) -> Result<u64> {
    let (engine, state) = call.split();
    let at = allocate(engine, state, bytes.len() as u64)?;
    probe_work::write(call.engine(), at, bytes)?;
    call.write_pointer(to, at)?;
    Ok(1)
}

/// `BOOL AllocateAndInitializeSid(PSID_IDENTIFIER_AUTHORITY, BYTE, DWORD × 8, PSID *)`.
fn make(call: &mut ApiCall<'_>) -> Result<u64> {
    plainly(call, 0, |call| {
        let (from, count, to) = (call.arg(0)?, call.arg_u32(1)? as u8, call.arg(10)?);
        if count > 8 {
            return Err(Failure::Code(INVALID_SID));
        }
        let mut bytes = vec![1, count, 0, 0, 0, 0, 0, 0];
        probe_work::read(call.engine_ref(), from, &mut bytes[2..])?;
        for index in 0..usize::from(count) {
            bytes.extend(call.arg_u32(2 + index)?.to_le_bytes());
        }
        Ok(keep(call, &bytes, to)?)
    })
}

/// `PVOID FreeSid(PSID)`.
fn free(call: &mut ApiCall<'_>) -> Result<u64> {
    let at = call.arg(0)?;
    if at != 0 && !call.state_mut().heap.free(at) {
        return Err(call.fail(format!("{at:#x} was not allocated")));
    }
    Ok(0)
}

/// `BOOL EqualSid(PSID, PSID)`.
fn equal(call: &mut ApiCall<'_>) -> Result<u64> {
    plainly(call, 0, |call| {
        let (one, other) = (call.arg(0)?, call.arg(1)?);
        Ok(u64::from(sid_at(call, one)? == sid_at(call, other)?))
    })
}

/// `BOOL IsValidSid(PSID)`.
fn is_valid(call: &mut ApiCall<'_>) -> Result<u64> {
    let at = call.arg(0)?;
    Ok(u64::from(read(call, at)?.is_some()))
}

/// `DWORD GetLengthSid(PSID)`.
fn length(call: &mut ApiCall<'_>) -> Result<u64> {
    let at = call.arg(0)?;
    let count = probe_work::read_u8(call.engine_ref(), at + 1)?;
    Ok(8 + 4 * u64::from(count))
}

/// `DWORD GetSidLengthRequired(UCHAR)`.
fn length_of(call: &mut ApiCall<'_>) -> Result<u64> {
    Ok(u64::from(8 + 4 * (call.arg_u32(0)? & 0xFF)))
}

/// Where a part of an identifier is.
fn part(call: &mut ApiCall<'_>, offset: u64) -> Result<u64> {
    Ok(call.arg(0)? + offset)
}

/// `PDWORD GetSidSubAuthority(PSID, DWORD)`.
fn sub_authority(call: &mut ApiCall<'_>) -> Result<u64> {
    let index = u64::from(call.arg_u32(1)?);
    part(call, 8 + 4 * index)
}

/// `BOOL CopySid(DWORD, PSID to, PSID)`.
fn copy(call: &mut ApiCall<'_>) -> Result<u64> {
    plainly(call, 0, |call| {
        let (size, to, from) = (call.arg_u32(0)?, call.arg(1)?, call.arg(2)?);
        let bytes = bytes_of(&sid_at(call, from)?);
        if bytes.len() > size as usize {
            return Err(Failure::Code(INSUFFICIENT_BUFFER));
        }
        probe_work::write(call.engine(), to, &bytes)?;
        Ok(1)
    })
}

/// `BOOL InitializeSid(PSID, PSID_IDENTIFIER_AUTHORITY, BYTE)`.
fn initialize(call: &mut ApiCall<'_>) -> Result<u64> {
    plainly(call, 0, |call| {
        let (to, from, count) = (call.arg(0)?, call.arg(1)?, call.arg_u32(2)? as u8);
        if count > MOST_PARTS {
            return Err(Failure::Code(INVALID_PARAMETER));
        }
        let mut bytes = [1, count, 0, 0, 0, 0, 0, 0];
        probe_work::read(call.engine_ref(), from, &mut bytes[2..])?;
        probe_work::write(call.engine(), to, &bytes)?;
        Ok(1)
    })
}

fn well_known_at(call: &mut ApiCall<'_>, index: usize) -> Result<Sid> {
    let number = call.arg_u32(index)?;
    let what = || call.fail(format!("well-known identifier {number} is not modelled"));
    well_known(number).ok_or_else(what)
}

/// `BOOL CreateWellKnownSid(WELL_KNOWN_SID_TYPE, PSID domain, PSID, DWORD *size)`.
fn make_well_known(call: &mut ApiCall<'_>) -> Result<u64> {
    plainly(call, 0, |call| {
        let bytes = bytes_of(&well_known_at(call, 0)?);
        let (to, size) = (call.arg(2)?, call.arg(3)?);
        let room = call.read_u32(size)?;
        call.write_u32(size, bytes.len() as u32)?;
        if (room as usize) < bytes.len() {
            return Err(Failure::Code(INSUFFICIENT_BUFFER));
        }
        probe_work::write(call.engine(), to, &bytes)?;
        Ok(1)
    })
}

/// `BOOL IsWellKnownSid(PSID, WELL_KNOWN_SID_TYPE)`.
fn is_well_known(call: &mut ApiCall<'_>) -> Result<u64> {
    let at = call.arg(0)?;
    let own = read(call, at)?;
    Ok(u64::from(own == Some(well_known_at(call, 1)?)))
}

/// `BOOL ConvertSidToStringSid(PSID, LPTSTR *)`.
fn write(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    plainly(call, 0, |call| {
        let (at, to) = (call.arg(0)?, call.arg(1)?);
        if at == 0 {
            return Err(Failure::Code(INVALID_PARAMETER));
        }
        let text = written(&sid_at(call, at)?) + "\0";
        let (engine, state) = call.split();
        let at = place(engine, state, &text, wide)?;
        call.write_pointer(to, at)?;
        Ok(1)
    })
}

/// `BOOL ConvertStringSidToSid(LPCTSTR, PSID *)`.
fn parse(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    plainly(call, 0, |call| {
        let (text, to) = (text(call, 0, wide)?, call.arg(1)?);
        let sid = parsed(&text).ok_or(Failure::Code(INVALID_SID))?;
        Ok(keep(call, &bytes_of(&sid), to)?)
    })
}

/// An `ACL`: its size, how much of it is used, and where its entries are.
fn entries(call: &ApiCall<'_>, at: u64) -> Done<(u64, u64, Vec<u64>)> {
    let wrong = Failure::Code(INVALID_ACL);
    let mut head = [0; 8];
    if at == 0 {
        return Err(wrong);
    }
    probe_work::read(call.engine_ref(), at, &mut head)?;
    let size = u64::from(u16::from_le_bytes([head[2], head[3]]));
    let count = u16::from_le_bytes([head[4], head[5]]);
    let (mut all, mut used) = (Vec::new(), 8);
    for _ in 0..count {
        let own = probe_work::read_u16(call.engine_ref(), at + used + 2)?;
        if own < 4 || used + u64::from(own) > size {
            return Err(wrong);
        }
        all.push(at + used);
        used += u64::from(own);
    }
    if !(2..=4).contains(&head[0]) || size < 8 {
        return Err(wrong);
    }
    Ok((size, used, all))
}

/// `BOOL InitializeAcl(PACL, DWORD size, DWORD revision)`.
fn make_list(call: &mut ApiCall<'_>) -> Result<u64> {
    plainly(call, 0, |call| {
        let (at, size, revision) = (call.arg(0)?, call.arg_u32(1)?, call.arg_u32(2)?);
        if size < 8 {
            return Err(Failure::Code(INSUFFICIENT_BUFFER));
        }
        if !(2..=4).contains(&revision) || size > 0xFFFC {
            return Err(Failure::Code(INVALID_PARAMETER));
        }
        let [low, high] = (size as u16).to_le_bytes();
        let head = [revision as u8, 0, low, high, 0, 0, 0, 0];
        probe_work::write(call.engine(), at, &head)?;
        Ok(1)
    })
}

/// `BOOL IsValidAcl(PACL)`.
fn is_valid_list(call: &mut ApiCall<'_>) -> Result<u64> {
    let at = call.arg(0)?;
    match entries(call, at) {
        Err(Failure::Stop(error)) => Err(error),
        found => Ok(u64::from(found.is_ok())),
    }
}

/// `BOOL AddAccessAllowedAce(PACL, DWORD revision, DWORD mask, PSID)`; the other has
/// flags before the mask.
fn add(call: &mut ApiCall<'_>, flagged: bool) -> Result<u64> {
    plainly(call, 0, |call| {
        let (at, next) = (call.arg(0)?, 2 + usize::from(flagged));
        let flags = if flagged { call.arg_u32(2)? } else { 0 };
        let (mask, sid) = (call.arg_u32(next)?, call.arg(next + 1)?);
        let sid = bytes_of(&sid_at(call, sid)?);
        let (size, used, all) = entries(call, at)?;
        let own = 8 + sid.len();
        if used + own as u64 > size {
            return Err(Failure::Code(ALLOTTED_SPACE_EXCEEDED));
        }
        let mut bytes = vec![0, flags as u8, own as u8, 0];
        bytes.extend(mask.to_le_bytes());
        bytes.extend(sid);
        probe_work::write(call.engine(), at + used, &bytes)?;
        let count = (all.len() as u16 + 1).to_le_bytes();
        probe_work::write(call.engine(), at + 4, &count)?;
        Ok(1)
    })
}

/// `BOOL GetAce(PACL, DWORD, LPVOID *)`.
fn entry(call: &mut ApiCall<'_>) -> Result<u64> {
    plainly(call, 0, |call| {
        let (at, index, to) = (call.arg(0)?, call.arg_u32(1)?, call.arg(2)?);
        let (_, _, all) = entries(call, at)?;
        let found = all.get(index as usize);
        call.write_pointer(to, *found.ok_or(Failure::Code(INVALID_PARAMETER))?)?;
        Ok(1)
    })
}

/// `BOOL GetAclInformation(PACL, LPVOID, DWORD, ACL_INFORMATION_CLASS)`.
fn list_facts(call: &mut ApiCall<'_>) -> Result<u64> {
    plainly(call, 0, |call| {
        let (at, to) = (call.arg(0)?, call.arg(1)?);
        let (room, class) = (call.arg_u32(2)?, call.arg_u32(3)?);
        let (size, used, all) = entries(call, at)?;
        let mut record = Record::new(&call.teb_layout());
        match class {
            1 => record.numbers(&[probe_work::read_u8(call.engine_ref(), at)?.into()]),
            2 => record.numbers(&[all.len() as u32, used as u32, (size - used) as u32]),
            _ => return Err(Failure::Code(INVALID_PARAMETER)),
        }
        if (room as usize) < record.bytes.len() {
            return Err(Failure::Code(INSUFFICIENT_BUFFER));
        }
        probe_work::write(call.engine(), to, &record.bytes)?;
        Ok(1)
    })
}

/// `BOOL InitializeSecurityDescriptor(PSECURITY_DESCRIPTOR, DWORD revision)`.
fn make_descriptor(call: &mut ApiCall<'_>) -> Result<u64> {
    let (at, revision) = (call.arg(0)?, call.arg_u32(1)?);
    if revision != 1 {
        call.set_last_error(UNKNOWN_REVISION)?;
        return Ok(0);
    }
    let mut record = Record::new(&call.teb_layout());
    record.numbers(&[1]);
    record.pointers(&[0; 4]);
    probe_work::write(call.engine(), at, &record.bytes)?;
    Ok(1)
}

/// A pointer of a descriptor: its number, the bit that says it is a default, and how
/// many arguments come before it.
type Pointer = (u64, u16, usize);
const OWNER: Pointer = (0, 1, 1);
const GROUP: Pointer = (1, 2, 1);
/// What is watched, and who may do what. The argument before says whether there is a
/// list, and so does the bit below.
const WATCHED: Pointer = (2, 0x20, 2);
const LIST: Pointer = (3, 8, 2);

/// The bits of a descriptor, and where its pointer `index` is.
fn descriptor(call: &ApiCall<'_>, at: u64, index: u64) -> Result<(u16, u64)> {
    let bits = probe_work::read_u16(call.engine_ref(), at + 2)?;
    if bits & SELF_RELATIVE != 0 {
        return Ok((bits, at + 4 + 4 * index));
    }
    let width = call.teb_layout().pointer_bytes();
    Ok((bits, at + width + index * width))
}

/// What the pointer at `from` of the descriptor at `at` points to, or 0.
fn pointed(call: &ApiCall<'_>, at: u64, bits: u16, from: u64) -> Result<u64> {
    if bits & SELF_RELATIVE == 0 {
        return call.read_pointer(from);
    }
    Ok(match call.read_u32(from)? {
        0 => 0,
        offset => at + u64::from(offset),
    })
}

/// `BOOL GetSecurityDescriptorControl(PSECURITY_DESCRIPTOR, PWORD, LPDWORD revision)`.
fn control(call: &mut ApiCall<'_>) -> Result<u64> {
    let (at, to, revision_to) = (call.arg(0)?, call.arg(1)?, call.arg(2)?);
    let bits = probe_work::read_u16(call.engine_ref(), at + 2)?;
    let revision = probe_work::read_u8(call.engine_ref(), at)?;
    probe_work::write(call.engine(), to, &bits.to_le_bytes())?;
    call.write_u32(revision_to, revision.into())?;
    Ok(1)
}

/// `DWORD GetSecurityDescriptorLength(PSECURITY_DESCRIPTOR)`.
fn descriptor_length(call: &mut ApiCall<'_>) -> Result<u64> {
    let at = call.arg(0)?;
    let (bits, first) = descriptor(call, at, 0)?;
    let mut size = match bits & SELF_RELATIVE {
        0 => first - at + 4 * call.teb_layout().pointer_bytes(),
        _ => 20,
    };
    for (index, default, count) in [OWNER, GROUP, WATCHED, LIST] {
        let (_, from) = descriptor(call, at, index)?;
        let part = pointed(call, at, bits, from)?;
        if part == 0 || count == 2 && bits & (default / 2) == 0 {
            continue;
        }
        let engine = call.engine_ref();
        let own = match count {
            2 => u64::from(probe_work::read_u16(engine, part + 2)?),
            _ => 8 + 4 * u64::from(probe_work::read_u8(engine, part + 1)?),
        };
        size += own.next_multiple_of(4);
    }
    Ok(size)
}

/// `BOOL SetSecurityDescriptorOwner(PSECURITY_DESCRIPTOR, PSID, BOOL defaulted)`, and
/// the others.
fn set(call: &mut ApiCall<'_>, (index, default, first): Pointer) -> Result<u64> {
    let (at, value) = (call.arg(0)?, call.arg(first)?);
    let present = first == 1 || call.arg_u32(1)? != 0;
    let defaulted = present && call.arg_u32(first + 1)? != 0;
    let (mut bits, to) = descriptor(call, at, index)?;
    if bits & SELF_RELATIVE != 0 {
        call.set_last_error(INVALID_DESCRIPTOR)?;
        return Ok(0);
    }
    bits = bits & !default | if defaulted { default } else { 0 };
    if first == 2 {
        let there = default / 2;
        bits = bits & !there | if present { there } else { 0 };
    }
    probe_work::write(call.engine(), at + 2, &bits.to_le_bytes())?;
    call.write_pointer(to, if present { value } else { 0 })?;
    Ok(1)
}

/// `BOOL GetSecurityDescriptorOwner(PSECURITY_DESCRIPTOR, PSID *, LPBOOL defaulted)`, and
/// the others.
fn get(call: &mut ApiCall<'_>, (index, default, first): Pointer) -> Result<u64> {
    let (at, to, defaulted) = (call.arg(0)?, call.arg(first)?, call.arg(first + 1)?);
    let (bits, from) = descriptor(call, at, index)?;
    let present = first == 1 || bits & (default / 2) != 0;
    if first == 2 {
        let out = call.arg(1)?;
        call.write_u32(out, present.into())?;
    }
    if present {
        let value = pointed(call, at, bits, from)?;
        call.write_pointer(to, value)?;
        call.write_u32(defaulted, (bits & default != 0).into())?;
    }
    Ok(1)
}

/// `BOOL IsValidSecurityDescriptor(PSECURITY_DESCRIPTOR)`.
fn is_valid_descriptor(call: &mut ApiCall<'_>) -> Result<u64> {
    let at = call.arg(0)?;
    let valid = at != 0 && probe_work::read_u8(call.engine_ref(), at)? == 1;
    Ok(u64::from(valid))
}

#[rustfmt::skip]
pub(in crate::winapi) const HANDLERS: &[Row] = &[
    ("AllocateAndInitializeSid", ShimAbi::stdcall(11), make),
    ("FreeSid", ShimAbi::stdcall(1), free),
    ("EqualSid", ShimAbi::stdcall(2), equal),
    ("IsValidSid", ShimAbi::stdcall(1), is_valid),
    ("GetLengthSid", ShimAbi::stdcall(1), length),
    ("GetSidLengthRequired", ShimAbi::stdcall(1), length_of),
    ("GetSidSubAuthorityCount", ShimAbi::stdcall(1), |call| part(call, 1)),
    ("GetSidIdentifierAuthority", ShimAbi::stdcall(1), |call| part(call, 2)),
    ("GetSidSubAuthority", ShimAbi::stdcall(2), sub_authority),
    ("CopySid", ShimAbi::stdcall(3), copy),
    ("InitializeSid", ShimAbi::stdcall(3), initialize),
    ("CreateWellKnownSid", ShimAbi::stdcall(4), make_well_known),
    ("IsWellKnownSid", ShimAbi::stdcall(2), is_well_known),
    ("ConvertSidToStringSidA", ShimAbi::stdcall(2), |call| write(call, false)),
    ("ConvertSidToStringSidW", ShimAbi::stdcall(2), |call| write(call, true)),
    ("ConvertStringSidToSidA", ShimAbi::stdcall(2), |call| parse(call, false)),
    ("ConvertStringSidToSidW", ShimAbi::stdcall(2), |call| parse(call, true)),
    ("InitializeAcl", ShimAbi::stdcall(3), make_list),
    ("IsValidAcl", ShimAbi::stdcall(1), is_valid_list),
    ("AddAccessAllowedAce", ShimAbi::stdcall(4), |call| add(call, false)),
    ("AddAccessAllowedAceEx", ShimAbi::stdcall(5), |call| add(call, true)),
    ("GetAce", ShimAbi::stdcall(3), entry),
    ("GetAclInformation", ShimAbi::stdcall(4), list_facts),
    ("InitializeSecurityDescriptor", ShimAbi::stdcall(2), make_descriptor),
    ("IsValidSecurityDescriptor", ShimAbi::stdcall(1), is_valid_descriptor),
    ("SetSecurityDescriptorOwner", ShimAbi::stdcall(3), |call| set(call, OWNER)),
    ("SetSecurityDescriptorGroup", ShimAbi::stdcall(3), |call| set(call, GROUP)),
    ("SetSecurityDescriptorDacl", ShimAbi::stdcall(4), |call| set(call, LIST)),
    ("SetSecurityDescriptorSacl", ShimAbi::stdcall(4), |call| set(call, WATCHED)),
    ("GetSecurityDescriptorSacl", ShimAbi::stdcall(4), |call| get(call, WATCHED)),
    ("GetSecurityDescriptorControl", ShimAbi::stdcall(3), control),
    ("GetSecurityDescriptorLength", ShimAbi::stdcall(1), descriptor_length),
    ("GetSecurityDescriptorOwner", ShimAbi::stdcall(3), |call| get(call, OWNER)),
    ("GetSecurityDescriptorGroup", ShimAbi::stdcall(3), |call| get(call, GROUP)),
    ("GetSecurityDescriptorDacl", ShimAbi::stdcall(4), |call| get(call, LIST)),
];
