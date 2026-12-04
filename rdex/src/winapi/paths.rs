//! Paths as texts, the way `shlwapi` takes them apart. Nothing here looks at a disk.

use remu64::Result;

use super::text::letters::lower;
use super::units::{encoded, read, width, write};
use super::world::{Row, pairs};
use super::{ApiCall, ShimAbi, probe_work};

const SLASH: u16 = b'\\' as u16;
const COLON: u16 = b':' as u16;
const DOT: u16 = b'.' as u16;
const SPACE: u16 = b' ' as u16;
const QUOTE: u16 = b'"' as u16;
/// `MAX_PATH`.
const MOST: usize = 260;

fn is_network(path: &[u16]) -> bool {
    path.starts_with(&[SLASH, SLASH]) && path.get(2) != Some(&u16::from(b'?'))
}

/// How long the root at the start of `path` is.
fn root(path: &[u16]) -> usize {
    if is_network(path) {
        // The server and the share.
        let mut ends = path.iter().enumerate().skip(2);
        let mut ends = ends.by_ref().filter(|(_, unit)| **unit == SLASH);
        return ends.nth(1).map_or(path.len(), |(at, _)| at);
    }
    match path {
        [_, COLON, SLASH, ..] => 3,
        [_, COLON, ..] => 2,
        [SLASH, ..] => 1,
        _ => 0,
    }
}

/// Where the last name begins.
fn name(path: &[u16]) -> usize {
    let parts = path.windows(2).enumerate();
    let begins = |pair: &[u16]| {
        [SLASH, COLON, u16::from(b'/')].contains(&pair[0])
            && ![SLASH, u16::from(b'/')].contains(&pair[1])
    };
    let mut begins = parts.filter(|(_, pair)| begins(pair));
    begins.next_back().map_or(0, |(at, _)| at + 1)
}

/// Where the last name's extension begins: at its dot, or at the end.
fn extension(path: &[u16]) -> usize {
    let mut found = None;
    for (at, unit) in path.iter().enumerate() {
        match *unit {
            DOT => found = Some(at),
            SLASH | SPACE => found = None,
            _ => {}
        }
    }
    found.unwrap_or(path.len())
}

/// Where the last name begins, with the slash before it, if there is something to remove.
fn folder_end(path: &[u16]) -> Option<usize> {
    let mut at = path
        .iter()
        .take(2)
        .take_while(|unit| **unit == SLASH)
        .count();
    let mut end = at;
    while let Some(unit) = path.get(at) {
        match *unit {
            SLASH => end = at,
            COLON => {
                end = at + 1;
                if path.get(end) == Some(&SLASH) {
                    end += 1;
                    at += 1;
                }
            }
            _ => {}
        }
        at += 1;
    }
    (end < path.len()).then_some(end)
}

/// `path` without its `.` and `..`.
fn canonical(path: &[u16]) -> Vec<u16> {
    let root = match path {
        [SLASH, SLASH, ..] => 2,
        [_, COLON, SLASH, ..] => 3,
        [SLASH, ..] => 1,
        _ => 0,
    };
    let (start, mut rest) = path.split_at(root);
    let mut made = start.to_vec();
    while !rest.is_empty() {
        let end = rest.iter().position(|unit| *unit == SLASH);
        let (part, next) = rest.split_at(end.unwrap_or(rest.len()));
        // The slash after the part goes with it, unless the part before it lost its own.
        let mut kept = false;
        match part {
            [DOT] => {
                if next.is_empty() && made.len() > root {
                    made.pop();
                }
            }
            [DOT, DOT] if made.len() > root => {
                made.pop();
                let before = made.iter().rposition(|unit| *unit == SLASH).unwrap_or(0);
                kept = before >= root;
                made.truncate(before.max(root));
            }
            [DOT, DOT] => {}
            part => {
                made.extend(part);
                kept = true;
            }
        }
        if kept && !next.is_empty() {
            made.push(SLASH);
        }
        rest = next.get(1..).unwrap_or_default();
    }
    while made.last() == Some(&DOT) {
        made.pop();
    }
    if made.is_empty() || matches!(made[..], [_, COLON]) {
        made.push(SLASH);
    }
    made
}

/// The place `path` names when the program is in `folder`.
fn combined(folder: &[u16], path: &[u16]) -> Vec<u16> {
    let mut all = match path {
        [SLASH, SLASH, ..] | [_, COLON, ..] => Vec::new(),
        [SLASH, ..] => folder[..root(folder)].to_vec(),
        _ => folder.to_vec(),
    };
    let path = match path {
        [SLASH, rest @ ..] if !all.is_empty() => rest,
        path => path,
    };
    if !all.is_empty() && !path.is_empty() && all.last() != Some(&SLASH) {
        all.push(SLASH);
    }
    all.extend(path);
    canonical(&all)
}

/// How long the folder is that both are in.
fn common(one: &[u16], other: &[u16]) -> usize {
    if is_network(one) != is_network(other) {
        return 0;
    }
    let (mut at, mut length) = (if is_network(one) { 2 } else { 0 }, 0);
    loop {
        let pair = (one.get(at), other.get(at));
        let ends = |unit: Option<&u16>| unit.is_none_or(|unit| *unit == SLASH);
        if ends(pair.0) && ends(pair.1) {
            length = at;
        }
        match pair {
            (Some(one), Some(other)) if lower(*one) == lower(*other) => at += 1,
            _ => break,
        }
    }
    // A drive has its slash.
    length + usize::from(length == 2)
}

/// Whether `path` is one of the names `patterns`, which have `;` between them.
fn matches(path: &[u16], patterns: &[u16]) -> Result<bool> {
    for pattern in patterns.split(|unit| *unit == u16::from(b';')) {
        let spaces = pattern.iter().take_while(|unit| **unit == SPACE).count();
        let pattern = &pattern[spaces..];
        let every = [u16::from(b'*'), DOT, u16::from(b'*')];
        if pattern == every || matches_one(path, pattern)? {
            return Ok(true);
        }
    }
    Ok(false)
}

fn matches_one(path: &[u16], pattern: &[u16]) -> Result<bool> {
    let (mut at, mut own, mut star) = (0, 0, None);
    while at < path.len() {
        probe_work::access(1)?;
        match pattern.get(own) {
            Some(unit) if *unit == u16::from(b'*') => {
                star = Some((at, own));
                own += 1;
            }
            Some(unit) if *unit == u16::from(b'?') || lower(*unit) == lower(path[at]) => {
                (at, own) = (at + 1, own + 1);
            }
            _ => {
                let Some((from, pattern_at)) = star else {
                    return Ok(false);
                };
                star = Some((from + 1, pattern_at));
                (at, own) = (from + 1, pattern_at + 1);
            }
        }
    }
    let rest = pattern[own..].iter();
    Ok(rest.into_iter().all(|unit| *unit == u16::from(b'*')))
}

/// Argument 0 and where it is.
fn path(call: &mut ApiCall<'_>, wide: bool) -> Result<(Vec<u16>, u64)> {
    let at = call.arg(0)?;
    Ok((read(call, at, wide)?, at))
}

/// Answer a place in argument 0.
fn place(call: &mut ApiCall<'_>, wide: bool, find: fn(&[u16]) -> usize) -> Result<u64> {
    let (text, at) = path(call, wide)?;
    Ok(at + find(&text) as u64 * width(wide))
}

fn answer(call: &mut ApiCall<'_>, wide: bool, is: fn(&[u16]) -> bool) -> Result<u64> {
    let (text, _) = path(call, wide)?;
    Ok(is(&text).into())
}

/// End argument 0 at `end`.
fn cut(call: &mut ApiCall<'_>, wide: bool, at: u64, end: usize) -> Result<()> {
    let end = at + end as u64 * width(wide);
    probe_work::write(call.engine(), end, &encoded(&[0], wide))
}

/// Write a path to `at`, if it fits.
fn put(call: &mut ApiCall<'_>, at: u64, path: &[u16], wide: bool) -> Result<u64> {
    if path.len() >= MOST {
        return Err(call.fail("a path that is too long is not modelled"));
    }
    write(call, at, path, wide)?;
    Ok(1)
}

/// Where a program's arguments begin in its command line.
fn arguments(path: &[u16]) -> usize {
    let mut quoted = false;
    for (at, unit) in path.iter().enumerate() {
        match *unit {
            QUOTE => quoted = !quoted,
            SPACE if !quoted => return at + 1,
            _ => {}
        }
    }
    path.len()
}

/// `LPTSTR PathFindNextComponent(LPCTSTR)`.
fn next_part(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    let (text, at) = path(call, wide)?;
    if text.is_empty() {
        return Ok(0);
    }
    let end = text.iter().position(|unit| *unit == SLASH);
    let end = end.map_or(text.len(), |end| {
        end + 1 + usize::from(text.get(end + 1) == Some(&SLASH))
    });
    Ok(at + end as u64 * width(wide))
}

/// `int PathGetDriveNumber(LPCTSTR)`.
fn drive(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    let (text, _) = path(call, wide)?;
    Ok(match text[..] {
        [letter, COLON, ..] if matches!(lower(letter), 0x61..=0x7A) => {
            (lower(letter) - 0x61).into()
        }
        _ => u32::MAX.into(),
    })
}

/// `BOOL PathRemoveFileSpec(LPTSTR)`.
fn remove_name(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    let (text, at) = path(call, wide)?;
    let Some(end) = folder_end(&text) else {
        return Ok(0);
    };
    cut(call, wide, at, end)?;
    Ok(1)
}

/// `void PathRemoveExtension(LPTSTR)`.
fn remove_extension(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    let (text, at) = path(call, wide)?;
    cut(call, wide, at, extension(&text))?;
    Ok(0)
}

/// `BOOL PathRenameExtension(LPTSTR, LPCTSTR)`, and `PathAddExtension`, which keeps one
/// that is there.
fn set_extension(call: &mut ApiCall<'_>, wide: bool, keep: bool) -> Result<u64> {
    let (mut text, at) = path(call, wide)?;
    let new = match call.arg(1)? {
        0 if keep => Vec::from_iter(".exe".encode_utf16()),
        new => read(call, new, wide)?,
    };
    let end = extension(&text);
    if keep && end < text.len() {
        return Ok(0);
    }
    text.truncate(end);
    text.extend(new);
    put(call, at, &text, wide)
}

/// `void PathStripPath(LPTSTR)`.
fn only_name(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    let (text, at) = path(call, wide)?;
    write(call, at, &text[name(&text)..], wide)?;
    Ok(0)
}

/// `BOOL PathStripToRoot(LPTSTR)`.
fn only_root(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    let (text, at) = path(call, wide)?;
    cut(call, wide, at, root(&text))?;
    Ok((root(&text) != 0).into())
}

/// `LPTSTR PathAddBackslash(LPTSTR)`: where the path ends now.
fn add_slash(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    let (mut text, at) = path(call, wide)?;
    if text.last().is_some_and(|unit| *unit != SLASH) {
        text.push(SLASH);
        put(call, at, &text, wide)?;
    }
    Ok(at + text.len() as u64 * width(wide))
}

/// `LPTSTR PathRemoveBackslash(LPTSTR)`: where the last letter was.
fn remove_slash(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    let (text, at) = path(call, wide)?;
    let last = text.len().saturating_sub(1);
    if text.last() == Some(&SLASH) && text.len() > root(&text) {
        cut(call, wide, at, last)?;
    }
    Ok(at + last as u64 * width(wide))
}

/// `BOOL PathQuoteSpaces(LPTSTR)`.
fn quote(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    let (mut text, at) = path(call, wide)?;
    if !text.contains(&SPACE) {
        return Ok(0);
    }
    text.insert(0, QUOTE);
    text.push(QUOTE);
    put(call, at, &text, wide)
}

/// `BOOL PathUnquoteSpaces(LPTSTR)`.
fn unquote(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    let (text, at) = path(call, wide)?;
    let [QUOTE, own @ .., QUOTE] = &text[..] else {
        return Ok(0);
    };
    put(call, at, own, wide)
}

/// `BOOL PathCanonicalize(LPTSTR, LPCTSTR)`.
fn canonicalize(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    let (to, from) = (call.arg(0)?, call.arg(1)?);
    let text = read(call, from, wide)?;
    put(call, to, &canonical(&text), wide)
}

/// `LPTSTR PathCombine(LPTSTR, LPCTSTR folder, LPCTSTR)`.
fn combine(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    let to = call.arg(0)?;
    let mut parts = [Vec::new(), Vec::new()];
    for (part, index) in parts.iter_mut().zip(1..) {
        match call.arg(index)? {
            0 => {}
            at => *part = read(call, at, wide)?,
        }
    }
    put(call, to, &combined(&parts[0], &parts[1]), wide)?;
    Ok(to)
}

/// `BOOL PathAppend(LPTSTR, LPCTSTR)`.
fn append(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    let (text, at) = path(call, wide)?;
    let more = call.arg(1)?;
    let mut more = read(call, more, wide)?;
    if !is_network(&more) {
        let slashes = more.iter().take_while(|unit| **unit == SLASH).count();
        more.drain(..slashes);
    }
    put(call, at, &combined(&text, &more), wide)
}

/// `BOOL PathMatchSpec(LPCTSTR, LPCTSTR)`.
fn match_names(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    let (text, _) = path(call, wide)?;
    let patterns = call.arg(1)?;
    let patterns = read(call, patterns, wide)?;
    Ok(matches(&text, &patterns)?.into())
}

/// Arguments 0 and 1, which are paths.
fn two(call: &mut ApiCall<'_>, wide: bool) -> Result<[Vec<u16>; 2]> {
    let (one, other) = (call.arg(0)?, call.arg(1)?);
    Ok([read(call, one, wide)?, read(call, other, wide)?])
}

/// `BOOL PathIsPrefix(LPCTSTR, LPCTSTR)`.
fn is_prefix(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    let [one, other] = two(call, wide)?;
    Ok((common(&one, &other) == one.len()).into())
}

/// `BOOL PathIsSameRoot(LPCTSTR, LPCTSTR)`.
fn same_root(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    let [one, other] = two(call, wide)?;
    let root = root(&one);
    Ok((root != 0 && common(&one, &other) >= root).into())
}

/// `int PathCommonPrefix(LPCTSTR, LPCTSTR, LPTSTR)`.
fn common_folder(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    let [one, other] = two(call, wide)?;
    let (length, to) = (common(&one, &other), call.arg(2)?);
    if to != 0 {
        write(call, to, &one[..length.min(one.len())], wide)?;
    }
    Ok(length as u64)
}

/// `LPTSTR PathBuildRoot(LPTSTR, int drive)`.
fn build_root(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    let (to, drive) = (call.arg(0)?, call.arg_u32(1)?);
    if drive < 26 {
        write(call, to, &[b'A' as u16 + drive as u16, COLON, SLASH], wide)?;
    }
    Ok(to)
}

fn is_root(path: &[u16]) -> bool {
    !path.is_empty() && root(path) == path.len() && !matches!(path, [_, COLON])
}

fn is_relative(path: &[u16]) -> bool {
    !matches!(path, [SLASH, ..] | [_, COLON, ..])
}

fn is_name(path: &[u16]) -> bool {
    !path.contains(&SLASH) && !path.contains(&COLON)
}

/// An address such as `http://x`: a scheme of two letters or more.
fn is_address(path: &[u16]) -> bool {
    let scheme = path.iter().position(|unit| *unit == COLON);
    let plain = |unit: &u16| {
        let letter = char::from_u32((*unit).into()).unwrap_or_default();
        letter.is_ascii_alphanumeric() || "+-.".contains(letter)
    };
    scheme.is_some_and(|end| end > 1 && path[..end].iter().all(plain))
}

#[rustfmt::skip]
pub(super) const PAIRS: &[Row] = pairs! {
    "PathFindFileNameA" "PathFindFileNameW" 1 |call, wide| place(call, wide, name);
    "PathFindExtensionA" "PathFindExtensionW" 1 |call, wide| place(call, wide, extension);
    "PathGetArgsA" "PathGetArgsW" 1 |call, wide| place(call, wide, arguments);
    "PathFindNextComponentA" "PathFindNextComponentW" 1 next_part;
    "PathIsRelativeA" "PathIsRelativeW" 1 |call, wide| answer(call, wide, is_relative);
    "PathIsUNCA" "PathIsUNCW" 1 |call, wide| answer(call, wide, is_network);
    "PathIsRootA" "PathIsRootW" 1 |call, wide| answer(call, wide, is_root);
    "PathIsFileSpecA" "PathIsFileSpecW" 1 |call, wide| answer(call, wide, is_name);
    "PathIsURLA" "PathIsURLW" 1 |call, wide| answer(call, wide, is_address);
    "PathGetDriveNumberA" "PathGetDriveNumberW" 1 drive;
    "PathRemoveFileSpecA" "PathRemoveFileSpecW" 1 remove_name;
    "PathRemoveExtensionA" "PathRemoveExtensionW" 1 remove_extension;
    "PathRenameExtensionA" "PathRenameExtensionW" 2 |call, wide| set_extension(call, wide, false);
    "PathAddExtensionA" "PathAddExtensionW" 2 |call, wide| set_extension(call, wide, true);
    "PathStripPathA" "PathStripPathW" 1 only_name;
    "PathStripToRootA" "PathStripToRootW" 1 only_root;
    "PathAddBackslashA" "PathAddBackslashW" 1 add_slash;
    "PathRemoveBackslashA" "PathRemoveBackslashW" 1 remove_slash;
    "PathQuoteSpacesA" "PathQuoteSpacesW" 1 quote;
    "PathUnquoteSpacesA" "PathUnquoteSpacesW" 1 unquote;
    "PathCanonicalizeA" "PathCanonicalizeW" 2 canonicalize;
    "PathCombineA" "PathCombineW" 3 combine;
    "PathAppendA" "PathAppendW" 2 append;
    "PathMatchSpecA" "PathMatchSpecW" 2 match_names;
    "PathIsPrefixA" "PathIsPrefixW" 2 is_prefix;
    "PathIsSameRootA" "PathIsSameRootW" 2 same_root;
    "PathCommonPrefixA" "PathCommonPrefixW" 3 common_folder;
    "PathBuildRootA" "PathBuildRootW" 2 build_root;
};
