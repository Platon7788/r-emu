//! Addresses and services of the Internet, as text.

/// A host and a port.
pub(super) type Address = (u32, u16);

/// The services programs ask for by name.
const SERVICES: &[(&str, u16, &str)] = &[
    ("echo", 7, "tcp"),
    ("ftp", 21, "tcp"),
    ("telnet", 23, "tcp"),
    ("smtp", 25, "tcp"),
    ("domain", 53, "tcp"),
    ("domain", 53, "udp"),
    ("tftp", 69, "udp"),
    ("http", 80, "tcp"),
    ("pop3", 110, "tcp"),
    ("ntp", 123, "udp"),
    ("imap", 143, "tcp"),
    ("ldap", 389, "tcp"),
    ("https", 443, "tcp"),
];

pub(super) fn service(
    name: &str,
    protocol: Option<&str>,
) -> Option<(&'static str, u16, &'static str)> {
    let mut all = SERVICES.iter();
    let found = all.find(|(own, _, kind)| {
        own.eq_ignore_ascii_case(name) && protocol.is_none_or(|protocol| protocol == *kind)
    });
    found.copied()
}

pub(super) fn service_at(port: u16) -> Option<&'static str> {
    let found = SERVICES.iter().find(|(_, own, _)| *own == port);
    found.map(|(name, ..)| *name)
}

/// `1.2.3.4`, and nothing else.
pub(super) fn v4(text: &str) -> Option<u32> {
    let mut address = 0;
    let mut parts = text.split('.');
    for _ in 0..4 {
        let part = parts.next()?;
        let digits = part.bytes().all(|b| b.is_ascii_digit());
        let digits = digits && (part == "0" || !part.starts_with('0'));
        let part: u8 = part.parse().ok().filter(|_| digits)?;
        address = address << 8 | u32::from(part);
    }
    parts.next().is_none().then_some(address)
}

/// The older forms too: fewer parts, octal and hexadecimal ones.
pub(super) fn any_v4(text: &str) -> Option<u32> {
    // Only blanks are an address, and nothing at all is none.
    if !text.is_empty() && text.trim().is_empty() {
        return Some(0);
    }
    let text = text.split([' ', '\t', '\n', '\r']).next()?;
    let number = |part: &str| {
        let lower = part.to_ascii_lowercase();
        match lower.strip_prefix("0x") {
            Some("") => None,
            Some(digits) => u32::from_str_radix(digits, 16).ok(),
            None if lower.len() > 1 && lower.starts_with('0') => {
                u32::from_str_radix(&lower, 8).ok()
            }
            None => lower.parse().ok(),
        }
    };
    let parts = text.split('.').map(number).collect::<Option<Vec<u32>>>()?;
    let (last, first) = parts.split_last()?;
    if first.len() > 3 || first.iter().any(|part| *part > 0xFF) {
        return None;
    }
    let room = 32 - 8 * first.len() as u32;
    let start = first
        .iter()
        .fold(0, |all, part| all << 8 | u64::from(*part));
    let fits = u64::from(*last) >> room == 0;
    fits.then_some((start << room) as u32 | last)
}

pub(super) fn written(address: u32) -> String {
    let [a, b, c, d] = address.to_be_bytes();
    format!("{a}.{b}.{c}.{d}")
}

pub(super) fn v6(text: &str) -> Option<[u8; 16]> {
    let groups = |text: &str| {
        let mut groups = Vec::new();
        let mut parts = text.split(':').peekable();
        while let Some(part) = parts.next() {
            if text.is_empty() {
                break;
            }
            if parts.peek().is_none()
                && let Some(address) = v4(part)
            {
                groups.extend([(address >> 16) as u16, address as u16]);
                break;
            }
            let digits = part.len() <= 4 && part.bytes().all(|b| b.is_ascii_hexdigit());
            let part = u16::from_str_radix(part, 16).ok();
            groups.push(part.filter(|_| digits)?);
        }
        Some(groups)
    };
    let all = match text.split_once("::") {
        None => groups(text).filter(|all| all.len() == 8)?,
        Some((start, end)) => {
            let (mut all, end) = (groups(start)?, groups(end)?);
            if all.len() + end.len() > 7 {
                return None;
            }
            all.extend(&[0; 8][all.len() + end.len()..]);
            all.extend(end);
            all
        }
    };
    let mut bytes = [0; 16];
    for (to, group) in bytes.as_chunks_mut::<2>().0.iter_mut().zip(all) {
        *to = group.to_be_bytes();
    }
    Some(bytes)
}

/// Some forms have an older address at their end.
pub(super) fn written_v6(bytes: &[u8; 16]) -> String {
    let groups = bytes.as_chunks::<2>().0.iter();
    let groups = Vec::from_iter(groups.map(|group| u16::from_be_bytes(*group)));
    let older = match groups[..6] {
        [0, 0, 0, 0, 0, 0] => groups[6] != 0,
        [0, 0, 0, 0, 0, 0xFFFF] | [0, 0, 0, 0, 0xFFFF, 0] | [.., 0 | 0x200, 0x5EFE] => true,
        _ => false,
    };
    if !older {
        return shortened(&groups);
    }
    let end = u32::from_be_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
    let start = shortened(&groups[..6]);
    let between = if start.ends_with(':') { "" } else { ":" };
    format!("{start}{between}{}", written(end))
}

/// The longest run of zeroes, the first of them, is `::`.
fn shortened(groups: &[u16]) -> String {
    let zeroes = |from: usize| {
        groups[from..]
            .iter()
            .take_while(|group| **group == 0)
            .count()
    };
    let longest = (0..groups.len()).rev().max_by_key(|from| zeroes(*from));
    let longest = longest.unwrap_or_default();
    let text = |groups: &[u16]| {
        let parts = groups.iter().map(|group| format!("{group:x}"));
        Vec::from_iter(parts).join(":")
    };
    match zeroes(longest) {
        0 | 1 => text(groups),
        count => {
            let (start, end) = (&groups[..longest], &groups[longest + count..]);
            format!("{}::{}", text(start), text(end))
        }
    }
}
