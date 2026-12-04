//! Security descriptors written as text, such as `D:(A;;GA;;;WD)`.

use remu64::Result;

use super::sids::{bytes_of, keep, parsed};
use super::tree::{Done, Failure, plainly};
use super::{Row, text};
use crate::winapi::{ApiCall, ShimAbi};

const INVALID_PARAMETER: u32 = 87;
const INVALID_FLAGS: u32 = 1004;
const NONE_MAPPED: u32 = 1332;
const INVALID_ACL: u32 = 1336;
const INVALID_SID: u32 = 1337;
const UNKNOWN_REVISION: u32 = 1305;
const BAD_ACE_TYPE: u32 = 1804;

/// The descriptor is in one piece.
const SELF_RELATIVE: u16 = 0x8000;
const HEADER: usize = 20;

const KINDS: [(&str, u8); 4] = [("A", 0), ("D", 1), ("AU", 2), ("ML", 0x11)];
const FLAGS: [(&str, u32); 7] = [
    ("OI", 1),
    ("CI", 2),
    ("NP", 4),
    ("IO", 8),
    ("ID", 0x10),
    ("SA", 0x40),
    ("FA", 0x80),
];
const RIGHTS: [(&str, u32); 28] = [
    ("GA", 0x1000_0000),
    ("GX", 0x2000_0000),
    ("GW", 0x4000_0000),
    ("GR", 0x8000_0000),
    ("SD", 0x1_0000),
    ("RC", 0x2_0000),
    ("WD", 0x4_0000),
    ("WO", 0x8_0000),
    ("CC", 1),
    ("DC", 2),
    ("LC", 4),
    ("SW", 8),
    ("RP", 0x10),
    ("WP", 0x20),
    ("DT", 0x40),
    ("LO", 0x80),
    ("CR", 0x100),
    ("FA", 0x1F_01FF),
    ("FR", 0x12_0089),
    ("FW", 0x12_0116),
    ("FX", 0x12_00A0),
    ("KA", 0xF_003F),
    ("KR", 0x2_0019),
    ("KW", 0x2_0006),
    ("KX", 0x2_0019),
    ("NW", 1),
    ("NR", 2),
    ("NX", 4),
];
/// Kinds of entries, and names of groups in a domain, that Windows knows and this does not.
const OTHER_KINDS: [&str; 14] = [
    "OA", "OD", "OU", "AL", "OL", "XA", "XD", "XU", "ZA", "RA", "SP", "TL", "FL", "AM",
];
const OTHER_NAMES: [&str; 22] = [
    "AA", "AP", "CA", "CD", "CN", "CY", "DA", "DC", "DD", "DG", "DU", "EA", "ER", "ES", "HA", "HO",
    "IS", "KA", "LA", "LG", "MU", "RS",
];

/// All of `text` in names of two letters: what they mean together.
fn names(text: &str, known: &[(&str, u32)]) -> Option<u32> {
    let pairs = text.as_bytes().chunks(2);
    let mut each = pairs.map(|pair| known.iter().find(|own| own.0.as_bytes() == pair));
    each.try_fold(0, |all, own| Some(all | own?.1))
}

fn rights(text: &str) -> Option<u32> {
    let (digits, base) = match text.strip_prefix("0x") {
        Some(digits) => (digits, 16),
        None if text.starts_with('0') => (text, 8),
        None => (text, 10),
    };
    if !digits.is_empty() && digits.chars().all(|digit| digit.is_digit(base)) {
        let number = u64::from_str_radix(digits, base).unwrap_or(u64::MAX);
        return Some(u32::try_from(number).unwrap_or(u32::MAX));
    }
    names(text, &RIGHTS)
}

/// A user or a group.
fn who(call: &ApiCall<'_>, text: &str) -> Done<Vec<u8>> {
    if text.is_empty() {
        return Err(Failure::Code(NONE_MAPPED));
    }
    if OTHER_NAMES.contains(&text) {
        return Err(call
            .fail(format!("the group {text} is not modelled"))
            .into());
    }
    let sid = parsed(text).ok_or(Failure::Code(INVALID_SID))?;
    Ok(bytes_of(&sid))
}

/// One entry, without its parentheses.
fn entry(call: &ApiCall<'_>, text: &str) -> Done<Vec<u8>> {
    let fields = Vec::from_iter(text.split(';'));
    let kind = fields[0].trim();
    if OTHER_KINDS.contains(&kind) {
        return Err(call
            .fail(format!("entries {kind:?} are not modelled"))
            .into());
    }
    let kind = KINDS.iter().find(|own| own.0 == kind);
    let kind = kind.ok_or(Failure::Code(BAD_ACE_TYPE))?.1;
    let [_, flags, mask, object, inherited, sid] = fields[..] else {
        return Err(Failure::Code(INVALID_PARAMETER));
    };
    if !object.trim().is_empty() || !inherited.trim().is_empty() {
        return Err(call.fail("entries for objects are not modelled").into());
    }
    let flags = names(flags.trim(), &FLAGS).ok_or(Failure::Code(INVALID_FLAGS))?;
    let mask = rights(mask).ok_or(Failure::Code(INVALID_ACL))?;
    let sid = who(call, sid)?;
    let mut bytes = vec![kind, flags as u8, 8 + sid.len() as u8, 0];
    bytes.extend(mask.to_le_bytes());
    bytes.extend(sid);
    Ok(bytes)
}

/// A list and its bits, in the places the first list has them. `None` is no list.
fn list(call: &ApiCall<'_>, text: &str) -> Done<(u16, Option<Vec<u8>>)> {
    let start = text.find('(').unwrap_or(text.len());
    let (mut head, mut rest) = text.split_at(start);
    head = head.trim();
    let (mut bits, mut none) = (0, false);
    while !head.is_empty() {
        let known = [
            ("P", 0x1000),
            ("AR", 0x100),
            ("AI", 0x400),
            ("NO_ACCESS_CONTROL", 0),
        ];
        let own = known.iter().find(|(name, _)| head.starts_with(name));
        let (name, bit) = own.ok_or(Failure::Code(INVALID_PARAMETER))?;
        (bits, none) = (bits | bit, none || *bit == 0);
        head = &head[name.len()..];
    }
    if none {
        return Ok((bits, None));
    }
    let (mut entries, mut count) = (Vec::new(), 0u16);
    while let Some(own) = rest.strip_prefix('(') {
        let (own, next) = own.split_once(')').ok_or(Failure::Code(INVALID_ACL))?;
        entries.extend(entry(call, own)?);
        (count, rest) = (count.wrapping_add(1), next.trim_start());
    }
    let Ok(size) = u16::try_from(8 + entries.len()) else {
        return Err(Failure::Code(INVALID_ACL));
    };
    let mut bytes = vec![2, 0];
    bytes.extend([size, count, 0].iter().flat_map(|word| word.to_le_bytes()));
    bytes.extend(entries);
    Ok((bits, Some(bytes)))
}

/// The descriptor `text` means, in one piece.
fn descriptor(call: &ApiCall<'_>, text: &str) -> Done<Vec<u8>> {
    let wrong = Failure::Code(INVALID_PARAMETER);
    let mut parts: [Option<&str>; 4] = [None; 4];
    let mut rest = text.trim_start();
    while let Some((name, own)) = rest.split_once(':') {
        let Some(index) = ["S", "D", "O", "G"].iter().position(|known| *known == name) else {
            return Err(wrong);
        };
        // The next part begins at the letter before the next colon.
        let end = own.find(':').map_or(own.len(), |at| at.saturating_sub(1));
        if !own.is_char_boundary(end) || parts[index].is_some() {
            return Err(wrong);
        }
        parts[index] = Some(&own[..end]);
        rest = &own[end..];
    }
    if !rest.is_empty() {
        return Err(wrong);
    }
    let (mut bits, mut places, mut body) = (SELF_RELATIVE, [0u32; 4], Vec::new());
    for (index, own) in parts.into_iter().enumerate() {
        let Some(own) = own else {
            continue;
        };
        let bytes = match index {
            0 | 1 => {
                let (own, bytes) = list(call, own)?;
                // The second list's bits are each before the first list's.
                bits |= if index == 0 { own << 1 | 0x10 } else { own | 4 };
                bytes
            }
            _ => Some(who(call, own.trim())?),
        };
        if let Some(bytes) = bytes {
            places[index] = (HEADER + body.len()) as u32;
            body.extend(bytes);
        }
    }
    let [system, own, owner, group] = places;
    let mut all = vec![1, 0];
    all.extend(bits.to_le_bytes());
    for place in [owner, group, system, own] {
        all.extend(place.to_le_bytes());
    }
    all.extend(body);
    Ok(all)
}

/// `BOOL ConvertStringSecurityDescriptorToSecurityDescriptor(LPCTSTR, DWORD revision,
/// PSECURITY_DESCRIPTOR *, PULONG size)`.
fn parse(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    plainly(call, 0, |call| {
        let (text, revision) = (text(call, 0, wide)?, call.arg_u32(1)?);
        let (to, size_to) = (call.arg(2)?, call.arg(3)?);
        if revision != 1 {
            return Err(Failure::Code(UNKNOWN_REVISION));
        }
        let bytes = descriptor(call, &text)?;
        if size_to != 0 {
            call.write_u32(size_to, bytes.len() as u32)?;
        }
        Ok(keep(call, &bytes, to)?)
    })
}

pub(in crate::winapi) const HANDLERS: &[Row] = &[
    (
        "ConvertStringSecurityDescriptorToSecurityDescriptorA",
        ShimAbi::stdcall(4),
        |call| parse(call, false),
    ),
    (
        "ConvertStringSecurityDescriptorToSecurityDescriptorW",
        ShimAbi::stdcall(4),
        |call| parse(call, true),
    ),
];
