//! What a program learns and changes about a file or folder through its handle, and
//! how it opens one beside another.

use super::*;

const INSUFFICIENT_BUFFER: u32 = 122;
const MORE_DATA: u32 = 234;

/// `FILE_INFO_BY_HANDLE_CLASS`.
pub(super) const BASIC: u32 = 0;
pub(super) const STANDARD: u32 = 1;
pub(super) const NAME: u32 = 2;
pub(super) const DISPOSITION: u32 = 4;
pub(super) const END_OF_FILE: u32 = 6;
pub(super) const ATTRIBUTE_TAG: u32 = 9;
const ID_BOTH_DIRECTORY: u32 = 10;
const ID_BOTH_DIRECTORY_RESTART: u32 = 11;
const ID: u32 = 18;
pub(super) const DISPOSITION_EX: u32 = 21;

/// A directory entry's size before its name.
const ENTRY: usize = 104;

impl Disk {
    /// Where `node` is, in upper case; `None` when it was deleted.
    pub(super) fn place(&self, node: usize) -> Result<Option<Vec<u16>>> {
        probe_work::access(self.paths.len() as u64)?;
        let found = self.paths.iter().find(|(_, own)| **own == node);
        Ok(found.map(|(path, _)| path.clone()))
    }

    /// The path with its letters as they were written.
    pub(super) fn shown(&self, path: &[u16]) -> String {
        let ends = (0..path.len()).filter(|&at| path[at] == u16::from(b'\\'));
        let parts = ends
            .chain([path.len()])
            .filter_map(|end| self.at(&path[..end]));
        let names: Vec<&str> = parts.map(|node| &self.nodes[node].name[..]).collect();
        names.join("\\")
    }
}

/// An open file's node.
fn node(call: &mut ApiCall<'_>) -> Done<(u32, usize)> {
    let object = own(call)?;
    Ok((object, disk_of(call).open[&object].node))
}

/// What a class of `GetFileInformationByHandleEx` tells of an open file.
pub(super) fn about(call: &mut ApiCall<'_>, object: u32, class: u32) -> Done<Vec<u8>> {
    let number = disk_of(call).open[&object].node;
    let disk = disk_of(call);
    let node = &disk.nodes[number];
    let mut bytes = Vec::new();
    let mut add = |values: &[u64]| bytes.extend(values.iter().flat_map(|v| v.to_le_bytes()));
    match class {
        BASIC => {
            add(&node.times);
            add(&[node.times[2], shown(node.attributes).into()]);
        }
        STANDARD => {
            let folder = u64::from(node.data.is_none());
            let room = node.size().next_multiple_of(4096);
            let dying = u64::from(disk.open[&object].dying);
            let links = u64::from(disk.links(number));
            add(&[room, node.size(), links | dying << 32 | folder << 40]);
        }
        ATTRIBUTE_TAG => add(&[shown(node.attributes).into()]),
        ID => add(&[SERIAL.into(), number as u64 + 1, 0]),
        NAME => {
            let path = disk.place(number)?.ok_or(Failure::Code(ACCESS_DENIED))?;
            // Without the drive.
            let name = encode(&disk.shown(&path)[2..], true);
            let name = if name.is_empty() {
                encode("\\", true)
            } else {
                name
            };
            bytes.extend((name.len() as u32).to_le_bytes());
            bytes.extend(name);
        }
        _ => {
            let error = call.fail(format!("class {class} of it is not modelled"));
            return Err(error.into());
        }
    }
    Ok(bytes)
}

/// `BOOL GetFileInformationByHandleEx(HANDLE, FILE_INFO_BY_HANDLE_CLASS, LPVOID, DWORD)`.
fn get_information_ex(call: &mut ApiCall<'_>) -> Result<u64> {
    answer(call, 0, |call| {
        let (class, to, size) = (call.arg_u32(1)?, call.arg(2)?, call.arg_u32(3)? as usize);
        let (object, _) = node(call)?;
        if let ID_BOTH_DIRECTORY | ID_BOTH_DIRECTORY_RESTART = class {
            return list(call, object, class == ID_BOTH_DIRECTORY_RESTART);
        }
        let bytes = about(call, object, class)?;
        let fits = bytes.len() <= size;
        if !fits && (class != NAME || size < 8) {
            return Err(Failure::Code(BAD_LENGTH));
        }
        probe_work::write(call.engine(), to, &bytes[..bytes.len().min(size)])?;
        if !fits {
            return Err(Failure::Code(MORE_DATA));
        }
        Ok(1)
    })
}

/// Fill the program's buffer with what is in its folder, from where the last call
/// ended or from the start.
fn list(call: &mut ApiCall<'_>, object: u32, restart: bool) -> Done<u64> {
    let (to, size) = (call.arg(2)?, call.arg_u32(3)? as usize);
    if size < ENTRY + 8 {
        return Err(Failure::Code(BAD_LENGTH));
    }
    let disk = disk_of(call);
    let node = disk.open[&object].node;
    if disk.nodes[node].data.is_some() {
        return Err(Failure::Code(INVALID_PARAMETER));
    }
    if restart || !disk.finds.contains_key(&object) {
        let folder = disk.place(node)?.ok_or(Failure::Code(ACCESS_DENIED))?;
        let find = Find {
            last: inside(&folder),
            folder,
            pattern: pattern("*"),
            dots: 0,
        };
        disk.finds.insert(object, find);
    }
    let mut bytes: Vec<u8> = Vec::new();
    let mut last = 0;
    loop {
        let mut find = disk.finds[&object].clone();
        let (name, number) = match found(disk, &mut find) {
            Ok(found) => found,
            Err(Failure::Code(NO_MORE_FILES)) if !bytes.is_empty() => break,
            Err(error) => return Err(error),
        };
        let name = encode(&name, true);
        let start = bytes.len().next_multiple_of(8);
        if start + ENTRY + name.len() > size {
            if bytes.is_empty() {
                return Err(Failure::Code(MORE_DATA));
            }
            break;
        }
        bytes.extend(&[0; 8][..start - bytes.len()]);
        if start != 0 {
            let next = (start - last) as u32;
            bytes[last..last + 4].copy_from_slice(&next.to_le_bytes());
        }
        last = start;
        let node = &disk.nodes[number];
        let room = node.size().next_multiple_of(4096);
        let [made, read, written] = node.times;
        for value in [0, made, read, written, written, node.size(), room] {
            bytes.extend(value.to_le_bytes());
        }
        bytes.extend(shown(node.attributes).to_le_bytes());
        bytes.extend((name.len() as u32).to_le_bytes());
        // No extended attributes and no short name.
        bytes.extend([0; 32]);
        bytes.extend((number as u64 + 1).to_le_bytes());
        bytes.extend(name);
        disk.finds.insert(object, find);
    }
    // NTFS passes `..` over when it did not fit in the first call.
    if let Some(find) = disk.finds.get_mut(&object) {
        find.dots = 2;
    }
    probe_work::write(call.engine(), to, &bytes)?;
    Ok(1)
}

/// `BOOL SetFileInformationByHandle(HANDLE, FILE_INFO_BY_HANDLE_CLASS, LPVOID, DWORD)`.
fn set_information(call: &mut ApiCall<'_>) -> Result<u64> {
    answer(call, 0, |call| {
        let (class, from, size) = (call.arg_u32(1)?, call.arg(2)?, call.arg_u32(3)?);
        change(call, class, from, size)?;
        Ok(1)
    })
}

/// Change the open file at argument 0 by a class of `SetFileInformationByHandle`.
pub(super) fn change(call: &mut ApiCall<'_>, class: u32, from: u64, size: u32) -> Done<()> {
    let (object, number) = node(call)?;
    let wanted = match class {
        BASIC => 40,
        DISPOSITION => 1,
        END_OF_FILE => 8,
        DISPOSITION_EX => 4,
        _ => {
            let error = call.fail(format!("class {class} of it is not modelled"));
            return Err(error.into());
        }
    };
    if (size as usize) < wanted {
        return Err(Failure::Code(BAD_LENGTH));
    }
    let mut bytes = [0; 40];
    probe_work::read(call.engine(), from, &mut bytes[..wanted])?;
    let word = |n: usize| u64::from_le_bytes(*bytes[8 * n..].first_chunk().expect("in it"));
    let open = disk_of(call).open[&object];
    match class {
        BASIC => {
            set_times(call, object, [word(0), word(1), word(2)])?;
            let node = &mut disk_of(call).nodes[number];
            let attributes = word(4) as u32 & 0x3127;
            if word(4) as u32 != 0 {
                node.attributes = attributes | node.attributes & FOLDER;
            }
        }
        END_OF_FILE => set_length(call, object, word(0))?,
        _ => {
            if open.access & DELETE == 0 {
                return Err(Failure::Code(ACCESS_DENIED));
            }
            let ignores_read_only = class == DISPOSITION_EX && bytes[0] & 0x10 != 0;
            let disk = disk_of(call);
            let delete = bytes[0] & 1 != 0;
            if delete && disk.nodes[number].attributes & READ_ONLY != 0 && !ignores_read_only {
                return Err(Failure::Code(ACCESS_DENIED));
            }
            if delete
                && let Some(place) = disk.place(number)?
                && next_in(&disk.paths, &place, &inside(&place))?.is_some()
            {
                return Err(Failure::Code(DIR_NOT_EMPTY));
            }
            let open = disk.open.get_mut(&object).expect("it is open");
            (open.delete_on_close, open.dying) = (delete, delete);
        }
    }
    Ok(())
}

/// Set when a file was made, read and written; 0 and -1 leave one as it is.
fn set_times(call: &mut ApiCall<'_>, object: u32, times: [u64; 3]) -> Done<()> {
    let disk = disk_of(call);
    let open = disk.open[&object];
    if open.access & (WRITE | TIMES) == 0 {
        return Err(Failure::Code(ACCESS_DENIED));
    }
    for (own, new) in disk.nodes[open.node].times.iter_mut().zip(times) {
        if new != 0 && new != u64::MAX {
            *own = new;
        }
    }
    Ok(())
}

/// `BOOL SetFileTime(HANDLE, const FILETIME *made, … *read, … *written)`.
fn set_file_time(call: &mut ApiCall<'_>) -> Result<u64> {
    answer(call, 0, |call| {
        let (object, _) = node(call)?;
        let mut times = [0; 3];
        for (n, time) in times.iter_mut().enumerate() {
            let from = call.arg(n + 1)?;
            let mut bytes = [0; 8];
            if from != 0 {
                probe_work::read(call.engine(), from, &mut bytes)?;
            }
            *time = u64::from_le_bytes(bytes);
        }
        set_times(call, object, times)?;
        Ok(1)
    })
}

/// `BOOL GetFileTime(HANDLE, LPFILETIME made, … read, … written)`.
fn get_file_time(call: &mut ApiCall<'_>) -> Result<u64> {
    answer(call, 0, |call| {
        let (_, number) = node(call)?;
        let times = disk_of(call).nodes[number].times;
        for (n, time) in times.into_iter().enumerate() {
            let to = call.arg(n + 1)?;
            if to != 0 {
                probe_work::write(call.engine(), to, &time.to_le_bytes())?;
            }
        }
        Ok(1)
    })
}

/// `DWORD GetFinalPathNameByHandle(HANDLE, LPTSTR, DWORD, DWORD flags)`.
fn final_path(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    answer(call, 0, |call| {
        let (to, size, flags) = (call.arg(1)?, call.arg_u32(2)?, call.arg_u32(3)?);
        let (_, number) = node(call)?;
        let disk = disk_of(call);
        let path = disk.place(number)?.ok_or(Failure::Code(ACCESS_DENIED))?;
        let mut path = disk.shown(&path);
        if path.len() == 2 {
            path.push('\\');
        }
        // Normalized or as it was opened is the same here.
        let path = match flags & !8 {
            0 => format!("{VERBATIM}{path}"),
            4 => path[2..].to_string(),
            _ => {
                let error = call.fail(format!("flags {flags:#x} are not modelled"));
                return Err(error.into());
            }
        };
        let length = give(call, &path, to, size, wide)?;
        if length > u64::from(size) {
            call.set_last_error(INSUFFICIENT_BUFFER)?;
        }
        Ok(length)
    })
}

pub(in crate::winapi::world) const PAIRS: &[Row] = pairs! {
    "GetFinalPathNameByHandleA" "GetFinalPathNameByHandleW" 4 final_path;
};

pub(in crate::winapi::world) const ROWS: &[Row] = &[
    (
        "GetFileInformationByHandleEx",
        ShimAbi::stdcall(4),
        get_information_ex,
    ),
    (
        "SetFileInformationByHandle",
        ShimAbi::stdcall(4),
        set_information,
    ),
    ("SetFileTime", ShimAbi::stdcall(4), set_file_time),
    ("GetFileTime", ShimAbi::stdcall(4), get_file_time),
];
