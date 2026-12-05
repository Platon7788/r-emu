//! The files of a simulated world: one drive, `C:`, held in memory.
//!
//! The answers, errors included, are those of Windows 11 26300 on NTFS;
//! `rdex/tests/whole_programs/files.c` compares them with the host again.
//! Anything else (streams, devices, shares, asynchronous handles) ends the run
//! by name.

use std::collections::BTreeMap;

use remu64::Result;

use super::tree::{
    Done, Failure, Paths, folder_of, inside, issue, key, last_part, next_in, plainly,
};
use super::{ApiCall, Row, ShimAbi, encode, give, grow, pipes, probe_work, text, world_of};
use crate::winapi::clock;
use crate::winapi::object::{INVALID_HANDLE_VALUE, close_own};
use crate::winapi::record::Record;

pub(super) mod by_handle;
pub(super) mod links;
pub(super) mod locks;
pub(super) mod mapped;
pub(super) mod names;
pub(super) mod native;
pub(super) mod settings;

use locks::{LOCKED, Lock};
use mapped::{Mapped, settle};

const NOT_FOUND: u32 = 2;
const PATH_NOT_FOUND: u32 = 3;
const ACCESS_DENIED: u32 = 5;
const INVALID_HANDLE: u32 = 6;
const NO_MORE_FILES: u32 = 18;
const SHARING_VIOLATION: u32 = 32;
const FILE_EXISTS: u32 = 80;
const INVALID_PARAMETER: u32 = 87;
const INVALID_NAME: u32 = 123;
const NEGATIVE_SEEK: u32 = 131;
const DIR_NOT_EMPTY: u32 = 145;
const ALREADY_EXISTS: u32 = 183;
const NOT_A_FOLDER: u32 = 267;
/// Only for [`status_of`]: the status it stands for has no last error of its own.
const IS_A_FOLDER: u32 = u32::MAX;

const READ_ONLY: u32 = 1;
const FOLDER: u32 = 0x10;
const ARCHIVE: u32 = 0x20;
const NORMAL: u32 = 0x80;

const READ: u32 = 1;
const WRITE: u32 = 2;
const DELETE: u32 = 4;
const APPEND: u32 = 8;
/// The right to set a file's times and attributes.
const TIMES: u32 = 16;
/// The right to map it as code.
const EXECUTE: u32 = 32;
/// Folders can be opened too.
const BACKUP_SEMANTICS: u32 = 0x0200_0000;
const DELETE_WHEN_CLOSED: u32 = 0x0400_0000;

/// A path that starts so is taken as it is.
const VERBATIM: &str = r"\\?\";
const LONGEST_PATH: usize = 259;
const LONGEST_NAME: usize = 255;
/// What keeping a name costs a run, beside its letters.
const NAME_COST: u64 = 256;
const BLOCK: usize = 4096;

/// The drive's serial number.
pub(super) const SERIAL: u32 = 0x5EAD_D15C;
const BAD_LENGTH: u32 = 24;
/// `FileStatBasicByNameInfo`.
const FILE_STAT_BASIC: u32 = 3;
const FILE_DEVICE_DISK: u32 = 7;
/// `FILE_DEVICE_SECURE_OPEN`.
const DEVICE_FLAGS: u32 = 0x100;

pub(super) const SYSTEM: &str = r"C:\Windows\System32";
/// The programs of Windows. What is in them is not known.
#[cfg(feature = "emulate")]
const PROGRAMS: &[&str] = &[
    "attrib",
    "bcdedit",
    "bitsadmin",
    "calc",
    "certutil",
    "cipher",
    "cmd",
    "cmstp",
    "conhost",
    "control",
    "cscript",
    "curl",
    "dllhost",
    "fsutil",
    "icacls",
    "ipconfig",
    "msiexec",
    "mshta",
    "net",
    "net1",
    "netsh",
    "netstat",
    "notepad",
    "nslookup",
    "ping",
    "reg",
    "regsvr32",
    "robocopy",
    "rundll32",
    "sc",
    "schtasks",
    "shutdown",
    "svchost",
    "systeminfo",
    "takeown",
    "tar",
    "taskkill",
    "tasklist",
    "timeout",
    "vssadmin",
    "wbadmin",
    "wevtutil",
    "where",
    "whoami",
    "wscript",
    "xcopy",
    r"wbem\WMIC",
    r"WindowsPowerShell\v1.0\powershell",
    r"..\explorer",
    r"..\regedit",
];
/// The size each of them has.
const PROGRAM_SIZE: u64 = 278_528;

/// Where temporary files go, as the environment says too.
pub(super) const TEMP: &str = r"C:\Users\User\AppData\Local\Temp";
#[cfg(feature = "emulate")]
const FOLDERS: [&str; 15] = [
    SYSTEM,
    r"C:\Windows\System32\wbem",
    r"C:\Windows\System32\WindowsPowerShell\v1.0",
    r"C:\Program Files",
    r"C:\ProgramData",
    TEMP,
    r"C:\Users\User\AppData\Roaming",
    r"C:\Users\User\Desktop",
    r"C:\Users\User\Documents",
    r"C:\Users\User\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup",
    r"C:\Users\User\AppData\Local\Microsoft\Windows\INetCache",
    r"C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Startup",
    r"C:\Users\Public\Desktop",
    r"C:\Program Files (x86)",
    r"C:\Program Files\Common Files",
];

#[derive(Clone)]
struct Node {
    /// The last part of its path, as it was written.
    name: String,
    /// `None` is a folder.
    data: Option<Vec<u8>>,
    attributes: u32,
    /// Created, read, written.
    times: [u64; 3],
    /// The program made it or changed what is in it.
    changed: bool,
    /// It is a program of Windows.
    closed: bool,
}

impl Node {
    fn size(&self) -> u64 {
        match self.closed {
            true => PROGRAM_SIZE,
            false => self.data.as_ref().map_or(0, Vec::len) as u64,
        }
    }
}

/// An open file, shared by the handles duplicated from one another.
#[derive(Clone, Copy)]
struct Open {
    node: usize,
    access: u32,
    share: u32,
    at: u64,
    delete_on_close: bool,
    /// The program said so after it opened it.
    dying: bool,
}

/// A search: the folder, what names must match, and the last path looked at.
#[derive(Clone)]
struct Find {
    folder: Vec<u16>,
    pattern: Vec<u16>,
    /// How many of `.` and `..` were looked at.
    dots: usize,
    last: Vec<u16>,
}

/// A path the program named.
#[derive(Clone)]
#[cfg_attr(
    not(feature = "emulate"),
    expect(dead_code, reason = "read by the run's result (feature emulate)")
)]
struct Seen {
    path: String,
    existed: bool,
}

#[cfg(feature = "emulate")]
/// A file or folder of a simulated world that the program named.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorldFile {
    /// Its full path.
    pub path: String,
    /// It was there before the program first named it.
    pub existed: bool,
    /// It is there at the end.
    pub exists: bool,
    /// What is in it, if the program made or changed it.
    pub written: Option<Vec<u8>>,
}

#[derive(Clone)]
pub(super) struct Disk {
    /// The folder relative paths start from; `C:` is the root.
    current: String,
    /// Every path, in upper case.
    paths: Paths,
    nodes: Vec<Node>,
    open: BTreeMap<u32, Open>,
    finds: BTreeMap<u32, Find>,
    seen: BTreeMap<Vec<u16>, Seen>,
    mapped: Mapped,
    locks: Vec<Lock>,
    /// The path each open file was opened by.
    by: BTreeMap<u32, Vec<u16>>,
}

/// Why a text is no path: the last error, or what is not modelled.
enum NoPath {
    Code(u32),
    Unmodelled(&'static str),
}

impl Disk {
    /// A new machine's folders and `files`. An error names the file that has no
    /// place there.
    #[cfg(feature = "emulate")]
    pub fn new(files: &BTreeMap<String, Vec<u8>>, now: u64) -> std::result::Result<Self, String> {
        let mut disk = Self {
            current: "C:".into(),
            paths: BTreeMap::new(),
            nodes: Vec::new(),
            open: BTreeMap::new(),
            finds: BTreeMap::new(),
            seen: BTreeMap::new(),
            mapped: Mapped::default(),
            locks: Vec::new(),
            by: BTreeMap::new(),
        };
        disk.create("C:", None, 0, now);
        let folders = FOLDERS.iter().map(|path| (*path, None));
        let files = files
            .iter()
            .map(|(path, bytes)| (path.as_str(), Some(bytes.clone())));
        for (path, data) in folders.chain(files) {
            let wrong = || format!("{path:?} is no place for a file");
            if !matches!(disk.full(path), Ok((full, false)) if full == path) {
                return Err(wrong());
            }
            for (at, _) in path.match_indices('\\') {
                match disk.at(&key(&path[..at])) {
                    Some(node) if disk.nodes[node].data.is_some() => return Err(wrong()),
                    Some(_) => {}
                    None => _ = disk.create(&path[..at], None, 0, now),
                }
            }
            if disk.at(&key(path)).is_some() {
                return Err(wrong());
            }
            disk.create(path, data, ARCHIVE, now);
        }
        for name in PROGRAMS {
            let path = match name.strip_prefix(r"..\") {
                Some(name) => format!(r"C:\Windows\{name}.exe"),
                None => format!(r"{SYSTEM}\{name}.exe"),
            };
            if disk.at(&key(&path)).is_none() {
                let node = disk.create(&path, Some(Vec::new()), ARCHIVE, now);
                disk.nodes[node].closed = true;
            }
        }
        for node in &mut disk.nodes {
            node.changed = false;
        }
        Ok(disk)
    }

    fn create(&mut self, path: &str, data: Option<Vec<u8>>, attributes: u32, now: u64) -> usize {
        let node = self.nodes.len();
        self.nodes.push(Node {
            name: last_part(path).into(),
            attributes: if data.is_none() { FOLDER } else { attributes },
            data,
            times: [now; 3],
            changed: true,
            closed: false,
        });
        self.paths.insert(key(path), node);
        node
    }

    /// The full path `text` means, and whether `text` ends in a separator.
    fn full(&self, text: &str) -> std::result::Result<(String, bool), NoPath> {
        self.spelled(text, false)
    }

    /// [`full`](Self::full), and perhaps for letters no name has.
    fn spelled(&self, text: &str, any: bool) -> std::result::Result<(String, bool), NoPath> {
        let text = text.replace('/', "\\");
        let verbatim = text.strip_prefix(VERBATIM);
        let text = verbatim.unwrap_or(&text);
        if text.is_empty() {
            return Err(NoPath::Code(PATH_NOT_FOUND));
        }
        if text.starts_with(r"\\") {
            return Err(NoPath::Unmodelled("a device or a network share"));
        }
        let mut letters = text.chars();
        let (drive, colon) = (letters.next(), letters.next());
        let rest = if colon == Some(':') {
            if !drive.is_some_and(|c| c.eq_ignore_ascii_case(&'c')) {
                return Err(NoPath::Code(PATH_NOT_FOUND));
            }
            letters.as_str()
        } else {
            text
        };
        let base = if rest.starts_with('\\') {
            ""
        } else {
            &self.current[2..]
        };
        let mut parts: Vec<&str> = Vec::new();
        for part in base.split('\\').chain(rest.split('\\')) {
            match part {
                "" | "." => {}
                ".." => _ = parts.pop(),
                part if verbatim.is_some() => parts.push(part),
                part => parts.push(part.strip_suffix('.').unwrap_or(part)),
            }
        }
        let folder = rest.ends_with('\\');
        if let Some(last) = parts.last_mut()
            && verbatim.is_none()
            && !folder
        {
            *last = last.trim_end_matches(['.', ' ']);
        }
        let wrong = |c: char| c < ' ' || "<>\"|?*".contains(c);
        if !any && parts.iter().any(|part| part.contains(wrong)) {
            return Err(NoPath::Code(INVALID_NAME));
        }
        if parts.iter().any(|part| part.contains(':')) {
            return Err(NoPath::Unmodelled("a file's other stream"));
        }
        if let Some(last) = parts.last() {
            let name = last.split('.').next().unwrap_or_default();
            let name = name.to_ascii_uppercase();
            let port = name.strip_prefix("COM").or(name.strip_prefix("LPT"));
            if ["CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"].contains(&name.as_str())
                || port.is_some_and(|n| n.len() == 1 && n.as_bytes()[0].is_ascii_digit())
            {
                return Err(NoPath::Unmodelled("a device"));
            }
        }
        let mut path = String::from("C:");
        for part in parts {
            path.push('\\');
            path.push_str(part);
        }
        Ok((path, folder))
    }

    fn at(&self, key: &[u16]) -> Option<usize> {
        self.paths.get(key).copied()
    }

    /// The last error for a path with nothing at it.
    fn missing(&self, key: &[u16]) -> u32 {
        match folder_of(key).and_then(|folder| self.at(folder)) {
            Some(node) if self.nodes[node].data.is_none() => NOT_FOUND,
            _ => PATH_NOT_FOUND,
        }
    }

    /// An error if someone has `node` open in a way that forbids this.
    fn shared(&self, node: usize, access: u32, share: u32) -> Done<()> {
        let data = |access: u32| access & (READ | WRITE | DELETE);
        if data(access) == 0 {
            return Ok(());
        }
        probe_work::access(self.open.len() as u64)?;
        let forbids = |open: &Open| {
            let theirs = data(open.access);
            open.node == node
                && theirs != 0
                && (theirs & !share != 0 || data(access) & !open.share != 0)
        };
        if self.open.values().any(forbids) {
            return Err(Failure::Code(SHARING_VIOLATION));
        }
        Ok(())
    }

    /// The last handle to an object was closed.
    pub fn closed(&mut self, object: u32) {
        self.mapped.closed(object);
        self.finds.remove(&object);
        let by = self.by.remove(&object).unwrap_or_default();
        if let Some(open) = self.open.remove(&object)
            && open.delete_on_close
        {
            // A file with more names keeps the others.
            if self.paths.get(&by) == Some(&open.node) {
                self.paths.remove(&by);
            } else {
                self.paths.retain(|_, node| *node != open.node);
            }
        }
    }

    #[cfg(feature = "emulate")]
    pub fn named(self) -> Vec<WorldFile> {
        let Self {
            paths, nodes, seen, ..
        } = self;
        seen.into_iter()
            .map(|(key, seen)| {
                let node = paths.get(&key).map(|&node| &nodes[node]);
                WorldFile {
                    path: seen.path,
                    existed: seen.existed,
                    exists: node.is_some(),
                    written: node
                        .filter(|node| node.changed)
                        .and_then(|n| n.data.clone()),
                }
            })
            .collect()
    }
}

/// Whether `name` matches a search's pattern, both in upper case. `<`, `>` and
/// `"` are what `*`, `?` and `.` become beside one another.
fn matches(pattern: &[u16], name: &[u16]) -> bool {
    let dot = u16::from(b'.');
    let last_dot = name.iter().rposition(|&unit| unit == dot);
    // Whether the rest of the pattern matches the name from each place on.
    let ends = name.iter().map(|_| false).chain([true, false]);
    let mut rest: Vec<bool> = ends.collect();
    for &p in pattern.iter().rev() {
        let mut here = rest.clone();
        for n in (0..=name.len()).rev() {
            let unit = name.get(n).copied();
            let skipped = unit.is_some() && rest[n + 1];
            here[n] = match u8::try_from(p).unwrap_or(0) {
                b'<' if Some(n) == last_dot => rest[n] || skipped,
                b'*' | b'<' => rest[n] || here[n + 1],
                b'>' if unit.is_none_or(|unit| unit == dot) => rest[n],
                b'>' => skipped,
                b'"' if unit.is_none() => rest[n],
                b'"' => unit == Some(dot) && skipped,
                _ => unit == Some(p) && skipped,
            };
        }
        rest = here;
    }
    rest[0]
}

/// A search's last part as the file system gets it.
fn pattern(text: &str) -> Vec<u16> {
    if text == "*.*" {
        return key("*");
    }
    let mut out = String::new();
    let mut letters = text.chars().peekable();
    while let Some(letter) = letters.next() {
        match (letter, letters.peek()) {
            ('?', _) => out.push('>'),
            ('*', Some('.')) => out.push('<'),
            ('.', None) => {}
            ('.', Some('*' | '?')) => out.push('"'),
            _ => out.push(letter),
        }
    }
    key(&out)
}

fn disk_of<'a>(call: &'a mut ApiCall<'_>) -> &'a mut Disk {
    &mut world_of(call).disk
}

/// Run `body`; its failure is the last error and the answer `otherwise`.
pub(super) fn answer(
    call: &mut ApiCall<'_>,
    otherwise: u64,
    body: impl FnOnce(&mut ApiCall<'_>) -> Done<u64>,
) -> Result<u64> {
    world_of(call);
    plainly(call, otherwise, body)
}

/// The run needs what is in a program of Windows, which only a given file says.
fn unknown(call: &ApiCall<'_>, path: &str) -> Failure {
    let what = format!("what is in {path} is not known; a file given to the world has it");
    call.fail(what).into()
}

/// What is at a path.
pub(super) enum Found {
    Data(String, [u8; 2]),
    Folder(String),
    Missing,
}

/// What is at `text`, with the full path and how a file starts.
pub(super) fn file_at(call: &mut ApiCall<'_>, text: &str) -> Done<Found> {
    let path = look(call, text)?;
    Ok(
        match path.node.map(|node| &disk_of(call).nodes[node].data) {
            None => Found::Missing,
            Some(None) => Found::Folder(path.full),
            Some(Some(data)) => {
                let start = data.first_chunk().copied().unwrap_or_default();
                let closed = path
                    .node
                    .is_some_and(|node| disk_of(call).nodes[node].closed);
                Found::Data(path.full, if closed { *b"MZ" } else { start })
            }
        },
    )
}

/// Whether there is a file at `text`.
pub(super) fn is_there(call: &mut ApiCall<'_>, text: &str) -> Result<bool> {
    let found = answer(call, 0, |call| {
        Ok(matches!(file_at(call, text)?, Found::Data(..)).into())
    })?;
    Ok(found == 1)
}

pub(super) fn current_folder(call: &mut ApiCall<'_>) -> String {
    let mut path = disk_of(call).current.clone();
    if path.len() == 2 {
        path.push('\\');
    }
    path
}

/// A path the program gave.
struct Path {
    full: String,
    key: Vec<u16>,
    node: Option<usize>,
    /// It ends in a separator.
    folder: bool,
}

fn path(call: &mut ApiCall<'_>, index: usize, wide: bool) -> Done<Path> {
    let text = text(call, index, wide)?;
    look(call, &text)
}

fn look(call: &mut ApiCall<'_>, text: &str) -> Done<Path> {
    let disk = disk_of(call);
    let (full, folder) = match disk.full(text) {
        Ok(found) => found,
        Err(NoPath::Code(code)) => return Err(Failure::Code(code)),
        Err(NoPath::Unmodelled(what)) => {
            return Err(call.fail(format!("{text:?} is {what}")).into());
        }
    };
    let key = key(&full);
    let verbatim = text.starts_with(VERBATIM);
    if key.len() > LONGEST_PATH && !verbatim {
        return Err(Failure::Code(PATH_NOT_FOUND));
    }
    if last_part(&full).encode_utf16().count() > LONGEST_NAME {
        return Err(Failure::Code(INVALID_NAME));
    }
    if !disk.seen.contains_key(&key) {
        grow(call, key.len() as u64 + NAME_COST)?;
    }
    let disk = disk_of(call);
    let node = disk.at(&key);
    disk.seen.entry(key.clone()).or_insert_with(|| Seen {
        path: full.clone(),
        existed: node.is_some(),
    });
    Ok(Path {
        full,
        key,
        node,
        folder,
    })
}

impl Path {
    fn node(&self, disk: &Disk) -> Done<usize> {
        match self.node {
            Some(node) if self.folder && disk.nodes[node].data.is_some() => {
                Err(Failure::Code(NOT_A_FOLDER))
            }
            Some(node) => Ok(node),
            None => Err(Failure::Code(disk.missing(&self.key))),
        }
    }

    /// An error unless something can be put here, where nothing is.
    fn free(&self, disk: &Disk) -> Done<()> {
        match disk.missing(&self.key) {
            NOT_FOUND => Ok(()),
            code => Err(Failure::Code(code)),
        }
    }
}

fn now(call: &mut ApiCall<'_>) -> u64 {
    clock::system_time_as_file_time(call.engine())
}

/// `HANDLE CreateFile(LPCTSTR, DWORD access, DWORD share, …, DWORD how, DWORD flags, HANDLE)`.
fn open(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    answer(call, INVALID_HANDLE_VALUE, |call| {
        let (asked, share) = (call.arg_u32(1)?, call.arg_u32(2)? & 7);
        let (how, flags) = (call.arg_u32(4)?, call.arg_u32(5)?);
        if !(1..=5).contains(&how) || how == 5 && asked & 0x4000_0000 == 0 {
            return Err(Failure::Code(INVALID_PARAMETER));
        }
        let text = text(call, 0, wide)?;
        if let Some(name) = pipes::name_of(&text) {
            if flags & 0x4000_0000 != 0 {
                return Err(call.fail("an overlapped pipe is not modelled").into());
            }
            return pipes::open(call, name, asked);
        }
        let path = look(call, &text)?;
        open_path(call, path, asked, share, how, flags)
    })
}

/// [`open`] for a path that was looked up.
fn open_path(
    call: &mut ApiCall<'_>,
    path: Path,
    asked: u32,
    share: u32,
    how: u32,
    flags: u32,
) -> Done<u64> {
    let mut access = 0;
    for (bits, means) in [
        (0xB200_0021, READ),
        (0x5000_0002, WRITE),
        (0x1001_0000, DELETE),
        (0x5000_0100, TIMES),
        (0x3000_0020, EXECUTE),
    ] {
        if asked & bits != 0 {
            access |= means;
        }
    }
    if asked & 4 != 0 && access & WRITE == 0 {
        access |= WRITE | APPEND;
    }
    let time = now(call);
    let disk = disk_of(call);
    let existed = path.node.is_some();
    let attributes = flags & 0x3127 | ARCHIVE;
    let node = match path.node {
        Some(node) if disk.nodes[node].data.is_none() => {
            let code = match how {
                _ if flags & BACKUP_SEMANTICS == 0 => ACCESS_DENIED,
                1 | 2 => FILE_EXISTS,
                5 => INVALID_PARAMETER,
                _ => 0,
            };
            if code != 0 {
                return Err(Failure::Code(code));
            }
            node
        }
        Some(_) if how == 1 => return Err(Failure::Code(FILE_EXISTS)),
        Some(_) => {
            let node = path.node(disk)?;
            let held = disk.nodes[node].attributes;
            let read_only = held & READ_ONLY != 0 && (access & WRITE != 0 || how == 2);
            if read_only || how == 2 && held & 6 & !flags != 0 {
                return Err(Failure::Code(ACCESS_DENIED));
            }
            node
        }
        None => {
            path.free(disk)?;
            if how == 3 || how == 5 {
                return Err(Failure::Code(NOT_FOUND));
            }
            if path.folder {
                return Err(Failure::Code(INVALID_NAME));
            }
            disk.create(&path.full, Some(Vec::new()), attributes, time)
        }
    };
    disk.shared(node, access, share)?;
    if disk.nodes[node].closed && access & (READ | WRITE | EXECUTE) != 0 {
        return Err(unknown(call, &path.full));
    }
    if existed && (how == 2 || how == 5) {
        if disk.mapped.holds(node) {
            return Err(Failure::Code(mapped::IS_MAPPED));
        }
        let node = &mut disk.nodes[node];
        node.data = Some(Vec::new());
        node.changed = true;
        node.times[2] = time;
        if how == 2 {
            node.attributes = attributes;
        }
    }
    let (handle, object) = issue(call, "File")?;
    let open = Open {
        node,
        access,
        share,
        at: 0,
        delete_on_close: flags & DELETE_WHEN_CLOSED != 0,
        dying: false,
    };
    let disk = disk_of(call);
    disk.open.insert(object, open);
    disk.by.insert(object, path.key);
    call.set_last_error(if existed && (how == 2 || how == 4) {
        ALREADY_EXISTS
    } else {
        0
    })?;
    Ok(handle)
}

/// The status a system call has for a last error.
pub(super) fn status_of(code: u32) -> u32 {
    match code {
        NOT_FOUND => 0xC000_0034,
        PATH_NOT_FOUND => 0xC000_003A,
        ACCESS_DENIED => 0xC000_0022,
        INVALID_HANDLE => 0xC000_0008,
        SHARING_VIOLATION => 0xC000_0043,
        INVALID_NAME => 0xC000_0033,
        NOT_A_FOLDER => 0xC000_0103,
        IS_A_FOLDER => 0xC000_00BA,
        FILE_EXISTS => 0xC000_0035,
        BAD_LENGTH => 0xC000_0004,
        DIR_NOT_EMPTY => 0xC000_0101,
        // The pipe is broken.
        109 => 0xC000_014B,
        _ => 0xC000_000D,
    }
}

/// The open file behind `handle`; `None` when it is something else.
pub(super) fn opened(call: &mut ApiCall<'_>, handle: u64) -> Option<u32> {
    let object = call.state().objects.foreign_object(handle)?;
    disk_of(call).open.contains_key(&object).then_some(object)
}

/// The open file behind argument 0.
fn own(call: &mut ApiCall<'_>) -> Done<u32> {
    let handle = call.arg_handle(0)?;
    if let Some(object) = opened(call, handle) {
        return Ok(object);
    }
    match super::stream(call, handle)? {
        Some(_) => Err(call
            .fail("a standard stream has no size or position")
            .into()),
        None => Err(Failure::Code(INVALID_HANDLE)),
    }
}

/// Go to a place of an open file; the last number is its end.
pub(super) fn go_to(call: &mut ApiCall<'_>, object: u32, place: u64) {
    let disk = disk_of(call);
    if let Some(open) = disk.open.get_mut(&object) {
        open.at = match place {
            u64::MAX => disk.nodes[open.node].size(),
            place => place,
        };
    }
}

/// `ReadFile`: how many bytes there were, or the last error.
pub(super) fn read(
    call: &mut ApiCall<'_>,
    object: u32,
    to: u64,
    size: u64,
) -> Result<std::result::Result<u64, u32>> {
    let open = disk_of(call).open[&object];
    if open.access & READ == 0 {
        return Ok(Err(ACCESS_DENIED));
    }
    if disk_of(call).locked(object, open.at, size, false) {
        return Ok(Err(LOCKED));
    }
    settle(call, open.node)?;
    let mut chunk = [0; BLOCK];
    let mut done = 0;
    while done < size {
        let Some(data) = &disk_of(call).nodes[open.node].data else {
            return Ok(Err(1));
        };
        let left = data.get((open.at + done) as usize..).unwrap_or_default();
        let count = left.len().min(BLOCK).min((size - done) as usize);
        if count == 0 {
            break;
        }
        chunk[..count].copy_from_slice(&left[..count]);
        probe_work::write(call.engine(), to.wrapping_add(done), &chunk[..count])?;
        done += count as u64;
    }
    if let Some(open) = disk_of(call).open.get_mut(&object) {
        open.at += done;
    }
    Ok(Ok(done))
}

/// `WriteFile`: how many bytes went in, or the last error.
pub(super) fn write(
    call: &mut ApiCall<'_>,
    object: u32,
    from: u64,
    size: u64,
) -> Result<std::result::Result<u64, u32>> {
    let open = disk_of(call).open[&object];
    if open.access & WRITE == 0 {
        return Ok(Err(ACCESS_DENIED));
    }
    mapped::unmapped(call, open.node)?;
    let time = now(call);
    let length = disk_of(call).nodes[open.node].size();
    let start = if open.access & APPEND != 0 {
        length
    } else {
        open.at
    };
    if disk_of(call).locked(object, start, size, true) {
        return Ok(Err(LOCKED));
    }
    if size != 0 {
        grow(call, start.saturating_sub(length))?;
    }
    let mut chunk = [0; BLOCK];
    let mut done = 0;
    while done < size {
        let chunk = &mut chunk[..(size - done).min(BLOCK as u64) as usize];
        probe_work::read(call.engine_ref(), from.wrapping_add(done), chunk)?;
        grow(call, chunk.len() as u64)?;
        let node = &mut disk_of(call).nodes[open.node];
        put(node, start + done, chunk);
        node.times[2] = time;
        done += chunk.len() as u64;
    }
    if let Some(open) = disk_of(call).open.get_mut(&object) {
        open.at = start + done;
    }
    Ok(Ok(done))
}

/// Lay `bytes` at `at`, with zeros between the old end and there. The caller has
/// counted what the file grows by.
fn put(node: &mut Node, at: u64, bytes: &[u8]) {
    let (Some(data), at) = (&mut node.data, at as usize) else {
        return;
    };
    while data.len() < at {
        let gap = (at - data.len()).min(BLOCK);
        data.extend_from_slice(&[0; BLOCK][..gap]);
    }
    let over = bytes.len().min(data.len() - at);
    data[at..at + over].copy_from_slice(&bytes[..over]);
    data.extend_from_slice(&bytes[over..]);
    node.changed = true;
}

pub(super) fn writable(call: &mut ApiCall<'_>, object: u32) -> bool {
    disk_of(call).open[&object].access & WRITE != 0
}

/// Move the position, and say where it is.
fn seek(call: &mut ApiCall<'_>, object: u32, by: i64, from: u32) -> Done<u64> {
    let disk = disk_of(call);
    let open = disk.open.get_mut(&object).expect("the caller found it");
    let base = match from {
        0 => 0,
        1 => open.at,
        2 => disk.nodes[open.node].size(),
        _ => return Err(Failure::Code(INVALID_PARAMETER)),
    };
    let to = (base as i64).checked_add(by).filter(|to| *to >= 0);
    open.at = to.ok_or(Failure::Code(NEGATIVE_SEEK))? as u64;
    Ok(open.at)
}

/// `DWORD SetFilePointer(HANDLE, LONG, PLONG high, DWORD from)`.
fn set_pointer(call: &mut ApiCall<'_>) -> Result<u64> {
    answer(call, 0xFFFF_FFFF, |call| {
        let object = own(call)?;
        let (low, high, from) = (call.arg_u32(1)?, call.arg(2)?, call.arg_u32(3)?);
        let mut by = i64::from(low as i32);
        if high != 0 {
            let mut bytes = [0; 4];
            probe_work::read(call.engine_ref(), high, &mut bytes)?;
            by = i64::from(low) | i64::from(i32::from_le_bytes(bytes)) << 32;
        }
        let at = seek(call, object, by, from)?;
        if high != 0 {
            probe_work::write(call.engine(), high, &((at >> 32) as u32).to_le_bytes())?;
        }
        call.set_last_error(0)?;
        Ok(at & 0xFFFF_FFFF)
    })
}

/// `BOOL SetFilePointerEx(HANDLE, LARGE_INTEGER, PLARGE_INTEGER, DWORD)`.
fn set_pointer_ex(call: &mut ApiCall<'_>) -> Result<u64> {
    answer(call, 0, |call| {
        let object = own(call)?;
        let by = call.arg_u64(1)? as i64;
        let after = 1 + call.wide_slots();
        let (to, from) = (call.arg(after)?, call.arg_u32(after + 1)?);
        let at = seek(call, object, by, from)?;
        if to != 0 {
            probe_work::write(call.engine(), to, &at.to_le_bytes())?;
        }
        Ok(1)
    })
}

/// `BOOL SetEndOfFile(HANDLE)`.
fn set_end(call: &mut ApiCall<'_>) -> Result<u64> {
    answer(call, 0, |call| {
        let object = own(call)?;
        let at = disk_of(call).open[&object].at;
        set_length(call, object, at)?;
        Ok(1)
    })
}

fn set_length(call: &mut ApiCall<'_>, object: u32, length: u64) -> Done<()> {
    let open = disk_of(call).open[&object];
    if open.access & (WRITE | APPEND) != WRITE {
        return Err(Failure::Code(ACCESS_DENIED));
    }
    let before = disk_of(call).nodes[open.node].size();
    if length < before && disk_of(call).mapped.holds(open.node) {
        return Err(Failure::Code(mapped::IS_MAPPED));
    }
    grow(call, length.saturating_sub(before))?;
    let time = now(call);
    let node = &mut disk_of(call).nodes[open.node];
    if let Some(data) = &mut node.data {
        data.truncate(length as usize);
    }
    put(node, length, &[]);
    node.times[2] = time;
    Ok(())
}

fn size(call: &mut ApiCall<'_>) -> Done<u64> {
    let object = own(call)?;
    let disk = disk_of(call);
    Ok(disk.nodes[disk.open[&object].node].size())
}

/// `DWORD GetFileSize(HANDLE, LPDWORD high)`.
fn get_size(call: &mut ApiCall<'_>) -> Result<u64> {
    answer(call, 0xFFFF_FFFF, |call| {
        let (size, high) = (size(call)?, call.arg(1)?);
        if high != 0 {
            probe_work::write(call.engine(), high, &((size >> 32) as u32).to_le_bytes())?;
        }
        Ok(size & 0xFFFF_FFFF)
    })
}

/// `BOOL GetFileSizeEx(HANDLE, PLARGE_INTEGER)`.
fn get_size_ex(call: &mut ApiCall<'_>) -> Result<u64> {
    answer(call, 0, |call| {
        let (size, to) = (size(call)?, call.arg(1)?);
        probe_work::write(call.engine(), to, &size.to_le_bytes())?;
        Ok(1)
    })
}

fn shown(attributes: u32) -> u32 {
    if attributes == 0 { NORMAL } else { attributes }
}

/// Attributes, times and size, in the order every structure has them.
fn facts(node: &Node, record: &mut Record, between: &[u32]) {
    record.numbers(&[shown(node.attributes)]);
    for time in node.times {
        record.numbers(&[time as u32, (time >> 32) as u32]);
    }
    record.numbers(between);
    record.numbers(&[(node.size() >> 32) as u32, node.size() as u32]);
}

/// `DWORD GetFileAttributes(LPCTSTR)`.
fn get_attributes(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    answer(call, 0xFFFF_FFFF, |call| {
        let path = path(call, 0, wide)?;
        let disk = disk_of(call);
        Ok(shown(disk.nodes[path.node(disk)?].attributes).into())
    })
}

/// `BOOL PathFileExists(LPCTSTR)`.
fn exists(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    Ok((get_attributes(call, wide)? != 0xFFFF_FFFF).into())
}

/// `BOOL PathIsDirectory(LPCTSTR)`: the attribute it has.
fn is_folder(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    Ok(match get_attributes(call, wide)? {
        0xFFFF_FFFF => 0,
        attributes => attributes & 0x10,
    })
}

/// `BOOL GetFileAttributesEx(LPCTSTR, GET_FILEEX_INFO_LEVELS, LPVOID)`.
fn get_attributes_ex(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    answer(call, 0, |call| {
        let (level, to) = (call.arg_u32(1)?, call.arg(2)?);
        if level != 0 {
            return Err(Failure::Code(INVALID_PARAMETER));
        }
        let path = path(call, 0, wide)?;
        let mut record = Record::new(&call.teb_layout());
        let disk = disk_of(call);
        facts(&disk.nodes[path.node(disk)?], &mut record, &[]);
        probe_work::write(call.engine(), to, &record.bytes)?;
        Ok(1)
    })
}

/// `BOOL GetFileInformationByHandle(HANDLE, LPBY_HANDLE_FILE_INFORMATION)`.
fn get_information(call: &mut ApiCall<'_>) -> Result<u64> {
    answer(call, 0, |call| {
        let (object, to) = (own(call)?, call.arg(1)?);
        let mut record = Record::new(&call.teb_layout());
        let disk = disk_of(call);
        let node = disk.open[&object].node;
        // The drive's serial number; then the links, and the file's own number.
        facts(&disk.nodes[node], &mut record, &[SERIAL]);
        record.numbers(&[disk.links(node), 0, node as u32 + 1]);
        probe_work::write(call.engine(), to, &record.bytes)?;
        Ok(1)
    })
}

/// `BOOL GetFileInformationByName(PCWSTR, FILE_INFO_BY_NAME_CLASS, PVOID, ULONG)`.
fn information_by_name(call: &mut ApiCall<'_>) -> Result<u64> {
    answer(call, 0, |call| {
        let (class, to, size) = (call.arg_u32(1)?, call.arg(2)?, call.arg_u32(3)?);
        if class != FILE_STAT_BASIC {
            return Err(call
                .fail(format!("class {class} of it is not modelled"))
                .into());
        }
        let path = path(call, 0, true)?;
        let disk = disk_of(call);
        let node = path.node(disk)?;
        let (number, links) = (node as u64 + 1, disk.links(node));
        let node = &disk.nodes[node];
        let mut values = vec![number];
        values.extend(node.times);
        // It was changed when it was written. Space is given in clusters.
        values.extend([
            node.times[2],
            node.size().next_multiple_of(4096),
            node.size(),
        ]);
        let mut bytes: Vec<u8> = values.into_iter().flat_map(u64::to_le_bytes).collect();
        let more = [
            shown(node.attributes),
            0,
            links,
            FILE_DEVICE_DISK,
            DEVICE_FLAGS,
            0,
            SERIAL,
            0,
        ];
        bytes.extend(more.into_iter().flat_map(u32::to_le_bytes));
        bytes.extend(u128::from(number).to_le_bytes());
        if (size as usize) < bytes.len() {
            return Err(Failure::Code(BAD_LENGTH));
        }
        probe_work::write(call.engine(), to, &bytes)?;
        Ok(1)
    })
}

/// `BOOL SetFileAttributes(LPCTSTR, DWORD)`.
fn set_attributes(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    answer(call, 0, |call| {
        let attributes = call.arg_u32(1)? & 0x3127;
        let path = path(call, 0, wide)?;
        let disk = disk_of(call);
        let node = path.node(disk)?;
        let folder = disk.nodes[node].attributes & FOLDER;
        disk.nodes[node].attributes = attributes | folder;
        Ok(1)
    })
}

/// `UINT GetTempFileName(LPCTSTR folder, LPCTSTR prefix, UINT number, LPTSTR)`:
/// number 0 takes the first free one and makes the file.
fn temp_name(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    answer(call, 0, |call| {
        let (folder, prefix) = (text(call, 0, wide)?, text(call, 1, wide)?);
        let (asked, to) = (call.arg_u32(2)? & 0xFFFF, call.arg(3)?);
        let time = now(call);
        let place = look(call, &folder)?;
        match place.node {
            Some(node) if disk_of(call).nodes[node].data.is_none() => {}
            _ => return Err(Failure::Code(NOT_A_FOLDER)),
        }
        let prefix: String = prefix.chars().take(3).collect();
        let name = |number: u32| format!("{prefix}{number:X}.tmp");
        let mut number = asked;
        if asked == 0 {
            number = 1;
            let inside = |number| format!("{}\\{}", place.full, name(number));
            while disk_of(call).at(&key(&inside(number))).is_some() {
                probe_work::access(1)?;
                number += 1;
            }
            let made = look(call, &inside(number))?;
            disk_of(call).create(&made.full, Some(Vec::new()), ARCHIVE, time);
        }
        let folder = folder.trim_end_matches('\\');
        let path = format!("{folder}\\{}", name(number));
        give(call, &path, to, u32::MAX, wide)?;
        Ok(number.into())
    })
}

/// `BOOL DeleteFile(LPCTSTR)`. The name goes at once; what is open stays open.
fn delete(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    answer(call, 0, |call| {
        let path = path(call, 0, wide)?;
        remove(call, &path)?;
        Ok(1)
    })
}

fn remove(call: &mut ApiCall<'_>, path: &Path) -> Done<()> {
    let disk = disk_of(call);
    let node = path.node(disk)?;
    let held = &disk.nodes[node];
    if held.data.is_none() || held.attributes & READ_ONLY != 0 {
        return Err(Failure::Code(ACCESS_DENIED));
    }
    disk.shared(node, DELETE, 7)?;
    disk.paths.remove(&path.key);
    Ok(())
}

/// `BOOL CreateDirectory(LPCTSTR, LPSECURITY_ATTRIBUTES)`.
fn make_folder(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    answer(call, 0, |call| {
        let time = now(call);
        let path = path(call, 0, wide)?;
        let disk = disk_of(call);
        if path.node.is_some() {
            return Err(Failure::Code(ALREADY_EXISTS));
        }
        path.free(disk)?;
        disk.create(&path.full, None, 0, time);
        Ok(1)
    })
}

/// `BOOL RemoveDirectory(LPCTSTR)`.
fn remove_folder(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    answer(call, 0, |call| {
        let path = path(call, 0, wide)?;
        let disk = disk_of(call);
        let node = path.node(disk)?;
        if disk.nodes[node].data.is_some() {
            return Err(Failure::Code(NOT_A_FOLDER));
        }
        if next_in(&disk.paths, &path.key, &inside(&path.key))?.is_some() {
            return Err(Failure::Code(DIR_NOT_EMPTY));
        }
        disk.shared(node, DELETE, 7)?;
        disk.paths.remove(&path.key);
        Ok(1)
    })
}

/// `BOOL MoveFileEx(LPCTSTR, LPCTSTR, DWORD)`.
fn rename(call: &mut ApiCall<'_>, flags: u32, wide: bool) -> Result<u64> {
    answer(call, 0, |call| {
        if flags & !0xb != 0 {
            return Err(call
                .fail(format!("flags {flags:#x} are not modelled"))
                .into());
        }
        let (from, to) = (path(call, 0, wide)?, path(call, 1, wide)?);
        let disk = disk_of(call);
        let node = from.node(disk)?;
        disk.shared(node, DELETE, 7)?;
        match to.node {
            Some(other) if other == node => {}
            Some(_) if flags & 1 == 0 => return Err(Failure::Code(ALREADY_EXISTS)),
            Some(other) => {
                let held = &disk.nodes[other];
                if held.data.is_none() || held.attributes & READ_ONLY != 0 {
                    return Err(Failure::Code(ACCESS_DENIED));
                }
                disk.shared(other, DELETE, 7)?;
            }
            None => to.free(disk)?,
        }
        if next_in(&disk.paths, &from.key, &inside(&from.key))?.is_some() {
            return Err(call
                .fail("renaming a folder with something in it is not modelled")
                .into());
        }
        disk.nodes[node].changed = true;
        disk.nodes[node].name = last_part(&to.full).into();
        disk.paths.remove(&from.key);
        disk.paths.insert(to.key, node);
        Ok(1)
    })
}

/// `BOOL CopyFile(LPCTSTR, LPCTSTR, BOOL keep)`.
fn copy(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    answer(call, 0, |call| {
        let keep = call.arg_u32(2)? != 0;
        let time = now(call);
        let (from, to) = (path(call, 0, wide)?, path(call, 1, wide)?);
        let disk = disk_of(call);
        let node = from.node(disk)?;
        disk.shared(node, READ, 3)?;
        match to.node {
            Some(_) if keep => return Err(Failure::Code(FILE_EXISTS)),
            Some(other) => {
                let held = &disk.nodes[other];
                if held.data.is_none() || held.attributes & 7 != 0 {
                    return Err(Failure::Code(ACCESS_DENIED));
                }
                disk.shared(other, WRITE, 0)?;
                if disk.mapped.holds(other) {
                    return Err(Failure::Code(mapped::IS_MAPPED));
                }
            }
            None => to.free(disk)?,
        }
        let source = &disk.nodes[node];
        if source.data.is_none() {
            return Err(Failure::Code(ACCESS_DENIED));
        }
        if source.closed {
            return Err(unknown(call, &from.full));
        }
        let size = source.size();
        grow(call, size)?;
        settle(call, node)?;
        let disk = disk_of(call);
        let Node {
            data,
            attributes,
            times,
            ..
        } = disk.nodes[node].clone();
        let target = match to.node {
            Some(other) => other,
            None => disk.create(&to.full, Some(Vec::new()), 0, time),
        };
        let target = &mut disk.nodes[target];
        target.data = data;
        target.closed = false;
        target.attributes = attributes | ARCHIVE;
        target.changed = true;
        target.times[2] = times[2];
        Ok(1)
    })
}

/// Put `bytes` in the file at `text`, instead of what it had.
pub(super) fn store(call: &mut ApiCall<'_>, text: &str, bytes: &[u8]) -> Done<()> {
    let path = look(call, text)?;
    grow(call, bytes.len() as u64)?;
    let handle = open_path(call, path, 0x4000_0000, 0, 2, ARCHIVE)?;
    let object = opened(call, handle).expect("just opened");
    let disk = disk_of(call);
    let node = disk.open[&object].node;
    put(&mut disk.nodes[node], 0, bytes);
    close_own(call.state_mut(), handle);
    Ok(())
}

/// The next name a search finds, and what is there.
fn found(disk: &Disk, find: &mut Find) -> Done<(String, usize)> {
    loop {
        if find.dots < 2 {
            let name = &".."[..=find.dots];
            find.dots += 1;
            // A drive's root has neither.
            if find.folder.len() > 2 && matches(&find.pattern, &key(name)) {
                let node = disk.at(&find.folder);
                let node = node.ok_or(Failure::Code(NO_MORE_FILES))?;
                return Ok((name.to_string(), node));
            }
            continue;
        }
        let Some((path, node)) = next_in(&disk.paths, &find.folder, &find.last)? else {
            return Err(Failure::Code(NO_MORE_FILES));
        };
        find.last = path.clone();
        if matches(&find.pattern, &path[find.folder.len() + 1..]) {
            return Ok((disk.nodes[node].name.clone(), node));
        }
    }
}

/// Fill a `WIN32_FIND_DATA` with the next name a search finds.
fn next(call: &mut ApiCall<'_>, object: u32, to: u64, wide: bool) -> Done<u64> {
    let mut record = Record::new(&call.teb_layout());
    let disk = disk_of(call);
    let mut find = disk.finds[&object].clone();
    let (name, node) = found(disk, &mut find)?;
    facts(&disk.nodes[node], &mut record, &[]);
    disk.finds.insert(object, find);
    record.numbers(&[0, 0]);
    let name = encode(&format!("{name}\0"), wide);
    // No short name behind it.
    let room = if wide { 520 } else { 260 };
    probe_work::write(call.engine(), to, &record.bytes)?;
    probe_work::write(call.engine(), to + 44, &name[..name.len().min(room)])?;
    probe_work::write(call.engine(), to + 44 + room as u64, &[0; 2])?;
    Ok(1)
}

/// `HANDLE FindFirstFileEx(LPCTSTR, FINDEX_INFO_LEVELS, LPVOID, FINDEX_SEARCH_OPS,
/// LPVOID, DWORD)`.
fn find_first_ex(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    let (level, to) = (call.arg_u32(1)?, call.arg(2)?);
    let (operation, filter, flags) = (call.arg_u32(3)?, call.arg(4)?, call.arg_u32(5)?);
    // Without short names, or with: there are none here. And folders only is a
    // hint. Letter case and the like are flags that change the answer.
    if level > 1 || operation > 1 || filter != 0 || flags & !2 != 0 {
        return Err(call.fail("this kind of search is not modelled"));
    }
    search_for(call, to, wide)
}

/// `HANDLE FindFirstFile(LPCTSTR, LPWIN32_FIND_DATA)`.
fn find_first(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    let to = call.arg(1)?;
    search_for(call, to, wide)
}

fn search_for(call: &mut ApiCall<'_>, to: u64, wide: bool) -> Result<u64> {
    answer(call, INVALID_HANDLE_VALUE, |call| {
        let asked = text(call, 0, wide)?.replace('/', "\\");
        let (folder, last) = match asked.rfind(['\\', ':']) {
            Some(at) => asked.split_at(at + 1),
            None => (".", &asked[..]),
        };
        match last {
            "" if asked.is_empty() => return Err(Failure::Code(PATH_NOT_FOUND)),
            "" => return Err(Failure::Code(INVALID_PARAMETER)),
            last if last.len() > 3 * LONGEST_NAME => return Err(Failure::Code(INVALID_NAME)),
            "." | ".." => return Err(call.fail("a search for this folder itself").into()),
            _ => {}
        }
        let folder = look(call, folder)?;
        match folder.node.map(|node| &disk_of(call).nodes[node].data) {
            Some(None) => {}
            Some(Some(_)) => return Err(Failure::Code(NOT_A_FOLDER)),
            None => return Err(Failure::Code(PATH_NOT_FOUND)),
        }
        let find = Find {
            last: inside(&folder.key),
            folder: folder.key,
            pattern: pattern(last),
            dots: 0,
        };
        let (handle, object) = issue(call, "Find")?;
        disk_of(call).finds.insert(object, find);
        match next(call, object, to, wide) {
            Err(Failure::Code(_)) => {
                close_own(call.state_mut(), handle);
                Err(Failure::Code(NOT_FOUND))
            }
            found => found.map(|_| handle),
        }
    })
}

/// The search behind argument 0.
fn search(call: &mut ApiCall<'_>) -> Done<(u64, u32)> {
    let handle = call.arg_handle(0)?;
    let object = call.state().objects.foreign_object(handle);
    object
        .filter(|object| disk_of(call).finds.contains_key(object))
        .map(|object| (handle, object))
        .ok_or(Failure::Code(INVALID_HANDLE))
}

/// `BOOL FindNextFile(HANDLE, LPWIN32_FIND_DATA)`.
fn find_next(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    answer(call, 0, |call| {
        let ((_, object), to) = (search(call)?, call.arg(1)?);
        next(call, object, to, wide)
    })
}

/// `BOOL FindClose(HANDLE)`.
fn find_close(call: &mut ApiCall<'_>) -> Result<u64> {
    answer(call, 0, |call| {
        let (handle, _) = search(call)?;
        close_own(call.state_mut(), handle);
        Ok(1)
    })
}

/// `DWORD GetCurrentDirectory(DWORD, LPTSTR)`.
fn current(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    let path = current_folder(call);
    let (size, to) = (call.arg_u32(0)?, call.arg(1)?);
    give(call, &path, to, size, wide)
}

/// `BOOL SetCurrentDirectory(LPCTSTR)`.
fn set_current(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    answer(call, 0, |call| {
        let path = path(call, 0, wide)?;
        let disk = disk_of(call);
        if disk.nodes[path.node(disk)?].data.is_some() {
            return Err(Failure::Code(NOT_A_FOLDER));
        }
        disk.current = path.full;
        Ok(1)
    })
}

/// `DWORD GetFullPathName(LPCTSTR, DWORD, LPTSTR, LPTSTR *last)`.
fn full_path(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    let asked = text(call, 0, wide)?;
    let (size, to, last) = (call.arg_u32(1)?, call.arg(2)?, call.arg(3)?);
    let Ok((mut path, folder)) = disk_of(call).spelled(&asked, true) else {
        return Err(call.fail(format!("{asked:?} is not modelled")));
    };
    if folder || path.len() == 2 {
        path.push('\\');
    }
    let length = give(call, &path, to, size, wide)?;
    if last != 0 && length < u64::from(size) {
        let start = path.len() - last_part(&path).len();
        let before = encode(&path[..start], wide).len() as u64;
        let at = if start == path.len() { 0 } else { to + before };
        call.write_pointer(last, at)?;
    }
    Ok(length)
}

pub(super) const PAIRS: &[Row] = pairs! {
    "CreateFileA" "CreateFileW" 7 open;
    "GetFileAttributesA" "GetFileAttributesW" 1 get_attributes;
    "PathFileExistsA" "PathFileExistsW" 1 exists;
    "PathIsDirectoryA" "PathIsDirectoryW" 1 is_folder;
    "GetFileAttributesExA" "GetFileAttributesExW" 3 get_attributes_ex;
    "SetFileAttributesA" "SetFileAttributesW" 2 set_attributes;
    "GetTempFileNameA" "GetTempFileNameW" 4 temp_name;
    "DeleteFileA" "DeleteFileW" 1 delete;
    "CreateDirectoryA" "CreateDirectoryW" 2 make_folder;
    "RemoveDirectoryA" "RemoveDirectoryW" 1 remove_folder;
    "MoveFileA" "MoveFileW" 2 (|call: &mut ApiCall<'_>, wide| rename(call, 2, wide));
    "MoveFileExA" "MoveFileExW" 3 (|call: &mut ApiCall<'_>, wide| {
        let flags = call.arg_u32(2)?;
        rename(call, flags, wide)
    });
    "CopyFileA" "CopyFileW" 3 copy;
    "FindFirstFileA" "FindFirstFileW" 2 find_first;
    "FindFirstFileExA" "FindFirstFileExW" 6 find_first_ex;
    "FindNextFileA" "FindNextFileW" 2 find_next;
    "GetCurrentDirectoryA" "GetCurrentDirectoryW" 2 current;
    "SetCurrentDirectoryA" "SetCurrentDirectoryW" 1 set_current;
    "GetFullPathNameA" "GetFullPathNameW" 4 full_path;
};

pub(super) const ROWS: &[Row] = &[
    ("SetFilePointer", ShimAbi::stdcall(4), set_pointer),
    ("SetFilePointerEx", ShimAbi::stdcall(5), set_pointer_ex),
    ("SetEndOfFile", ShimAbi::stdcall(1), set_end),
    ("GetFileSize", ShimAbi::stdcall(2), get_size),
    ("GetFileSizeEx", ShimAbi::stdcall(2), get_size_ex),
    (
        "GetFileInformationByName",
        ShimAbi::stdcall(4),
        information_by_name,
    ),
    (
        "GetFileInformationByHandle",
        ShimAbi::stdcall(2),
        get_information,
    ),
    ("FindClose", ShimAbi::stdcall(1), find_close),
];
